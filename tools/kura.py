#!/usr/bin/env python3
"""Kura のビルド・イメージ作成・QEMU 実行（tools/kura.py）

  python3 tools/kura.py build            # 全パッケージをビルドし、署名付きの起動イメージ（build/esp）を作る
  python3 tools/kura.py run              # QEMU（OVMF）で起動し、シリアル出力を表示する
  python3 tools/kura.py test             # 結合テスト（ktest）を QEMU で実行し、結果を判定する
  python3 tools/kura.py test-numa        # 4 コア・2 NUMA ノードで結合テストと NUMA の配置の検査を行う（T-13）
  python3 tools/kura.py test-unsigned    # 改ざんした initrd で起動し、ブートローダが拒否することを確かめる（T-09）
  python3 tools/kura.py test-tpm-seal    # 封印した鍵：ESP の鍵なしで読めること、ブートローダを変えると TPM が出さないこと
  python3 tools/kura.py test-nginx       # 本物の nginx（musl で静的リンク）を Linux 互換レイヤで動かし、ホストから HTTP で確かめる（T-12）
  python3 tools/kura.py test-loader-update  # ブートローダの更新：古いブートローダが鍵を封印し直して入れ替え、新しいブートローダが読めること
  python3 tools/kura.py test-rollback    # ディスク全体を古い写しに戻すと検知すること、古い版のイメージを拒むこと（TPM）
  python3 tools/kura.py test-secureboot  # UEFI Secure Boot：未署名・改ざん・db にない鍵で署名したブートローダをファームウェアが拒むこと（FR-01）
  python3 tools/kura.py test-fw-ref      # ファームウェアの更新：ベンダが署名した PCR 0 の参照値から予測して、窓なしで封印し直すこと
  python3 tools/kura.py test-fw-update   # ファームウェアの更新：署名した申込みで次の 1 回だけ PCR 0 を見ない封印を作り、新しいファームウェアで封印し直すこと
  python3 tools/kura.py test-port [aarch64|riscv64]  # AArch64・RISC-V 版のカーネルを QEMU の virt で起動し、移植の結合テスト（ptest）を行う（LR-10）
  python3 tools/kura.py test-dbx         # dbx の更新：KEK で署名した失効をブートローダが PCR 7 を予測して封印し直してから足し、失効したブートローダが拒まれること

TPM を使う起動では毎回、ホストの検証者（tools/attest.py）がゲストの証明のエージェント（TCP 7700、ホストの KURA_ATTEST_PORT）に
Quote・イベントログ・AK と EK の結び付き・EK の証明書（製造者の CA まで）を問い合わせて確かめる（ATTEST-CHECK、SR-07 の遠隔証明）。

QEMU のコア数は環境変数 KURA_SMP（既定 4）で変えられる。

署名鍵（開発用）は keys/dev_ed25519.pem に作る（リポジトリには入れない）。公開鍵はブートローダに埋め込む。
UEFI Secure Boot の鍵（PK・KEK・db、開発用）は keys/secureboot/ に作り、ブートローダを db の鍵で署名して、OVMF の変数ストアに
登録する。KURA_SECUREBOOT=0 で Secure Boot なし（署名のないブートローダ・通常の OVMF）で起動する。
"""
import datetime, hashlib, hmac, os, re, struct, subprocess, sys, shutil, time

KURA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(KURA)
def find_tsr():
    """Tsurugi コンパイラ：環境変数 TSR、PATH の tsr、隣に置いた tsurugi のビルド結果の順に探す"""
    if os.environ.get("TSR"):
        return os.environ["TSR"]
    p = shutil.which("tsr")
    if p:
        return p
    for c in [os.path.join(ROOT, "tsurugi", "target", "release", "tsr"), os.path.join(ROOT, "target", "release", "tsr")]:
        if os.path.exists(c):
            return c
    sys.exit("kura: Tsurugi compiler (tsr) not found; set TSR=/path/to/tsurugi/target/release/tsr")


TSR = find_tsr()
BUILD = os.path.join(KURA, "build")
KEY = os.path.join(KURA, "keys", "dev_ed25519.pem")
# ファームウェアのベンダの鍵（開発用の代わり）：新しいファームウェアの PCR 0 の参照値（\\kura\\fwref.sig）に署名する。
# 公開鍵はブートローダに埋め込む（boot/src/pubkey.tsr の FW_VENDOR_PUBKEY）。本番ではベンダの公開鍵に替える
FW_VENDOR_KEY = os.path.join(KURA, "keys", "fw_vendor_ed25519.pem")
# 機械の秘密（/data の暗号化の鍵の元。TPM の代わりに ESP に置く。リポジトリには入れない）
MACHINE_KEY = os.path.join(KURA, "keys", "machine.key")
SB_KEYS = os.path.join(KURA, "keys", "secureboot")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import secureboot  # noqa: E402


def use_secureboot():
    """UEFI Secure Boot で起動するか（FR-01）。KURA_SECUREBOOT=0 で外す"""
    return os.environ.get("KURA_SECUREBOOT", "1") != "0"


def sign_loader(pe):
    """ブートローダを Secure Boot の db の鍵で署名する（Authenticode）。KURA_SB_SIGN_CMD と KURA_SB_SIGN_CERT があれば、
    秘密鍵を手元に置かない外部の署名器（HSM など、secureboot.ExternalKey）で署名する。署名の前に .sbat 節を足す（shim から起動できるように）"""
    pe = secureboot.add_sbat(pe)
    cmd = os.environ.get("KURA_SB_SIGN_CMD")
    if cmd:
        c = secureboot.load_cert(os.environ["KURA_SB_SIGN_CERT"])
        return secureboot.sign(pe, secureboot.ExternalKey(cmd, c), c, authenticode)
    k = secureboot.keys(SB_KEYS)
    return secureboot.sign(pe, k["db"][0], k["db"][1], authenticode)


def machine_key():
    if not os.path.exists(MACHINE_KEY):
        os.makedirs(os.path.dirname(MACHINE_KEY), exist_ok=True)
        with open(MACHINE_KEY, "wb") as f:
            f.write(os.urandom(32))
        os.chmod(MACHINE_KEY, 0o600)
    return open(MACHINE_KEY, "rb").read()[:32]
IMAGE_VERSION = int(os.environ.get("KURA_IMAGE_VERSION", "1"))
# initrd に入れるもの：(initrd 内の名前, パッケージのディレクトリ)
PROGRAMS = [("root.elf", "root"), ("audit.elf", "servers/audit"), ("drv.elf", "servers/drv"), ("fs.elf", "servers/fs"),
            ("net.elf", "servers/net"), ("vnet.elf", "servers/vnet"), ("vblk.elf", "servers/vblk"), ("blk.elf", "servers/blk"), ("keys.elf", "servers/keys"), ("tpm.elf", "servers/tpm"), ("ntp.elf", "servers/ntp"), ("attest.elf", "servers/attest"), ("nvme.elf", "servers/nvme"), ("e1000e.elf", "servers/e1000e"), ("vcon.elf", "servers/vcon"), ("linux.elf", "compat/linux"), ("ktest.elf", "tests/ktest")]
EXTRA = [("policy.toml", "policy.toml"), ("www/index.html", "rootfs/www/index.html"), ("etc/ntp.conf", "rootfs/etc/ntp.conf")]  # (initrd 内の名前, ファイル)


def sh(cmd, cwd=None):
    r = subprocess.run(cmd, cwd=cwd)
    if r.returncode != 0:
        sys.exit("command failed: " + " ".join(cmd))


def ed_key(path):
    """Ed25519 の秘密鍵（なければ作る）"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        k = Ed25519PrivateKey.generate()
        with open(path, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(path, 0o600)
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), None)


def raw_pub(k):
    from cryptography.hazmat.primitives import serialization
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fw_vendor_key():
    return ed_key(FW_VENDOR_KEY)


def key():
    k = ed_key(KEY)
    pub = raw_pub(k)
    vpub = raw_pub(fw_vendor_key())
    src = ("//! ブートローダに埋め込む署名検証用の公開鍵（tools/kura.py が生成する。手で編集しない）\npub const PUBKEY: [32]u8 = [" + ", ".join("0x%02x" % b for b in pub) + "]\n"
           + "/// ファームウェアのベンダの公開鍵（\\kura\\fwref.sig の署名を確かめる）\npub const FW_VENDOR_PUBKEY: [32]u8 = [" + ", ".join("0x%02x" % b for b in vpub) + "]\n")
    p = os.path.join(KURA, "boot", "src", "pubkey.tsr")
    if not os.path.exists(p) or open(p).read() != src:
        with open(p, "w") as f:
            f.write(src)
    return k


def build_pkg(d, release=True):
    sh([TSR, "build"] + (["--release"] if release else []), cwd=os.path.join(KURA, d))
    prof = "release" if release else "debug"
    return os.path.join(KURA, d, "target", prof)


# 移植（LR-10）：機械 → (QEMU, 機械の引数, initrd を置く物理アドレス)。カーネル・libos・ptest は機械ごとのマニフェストでビルドする
PORTS = {
    "aarch64": ("qemu-system-aarch64", ["-M", "virt,gic-version=2", "-cpu", "cortex-a72"], 0x4800_0000),
    "riscv64": ("qemu-system-riscv64", ["-M", "virt"], 0x8800_0000),
}


def test_port(arch):
    """AArch64・RISC-V 版：カーネルと ptest をビルドし、ptest を root task にした initrd で QEMU の virt を起動して結果を判定する"""
    qemu_bin, margs, addr = PORTS[arch]
    kdir = build_pkg(os.path.join("kernel", "port", arch))
    tdir = build_pkg(os.path.join("tests", "ptest", arch))
    os.makedirs(BUILD, exist_ok=True)
    ird = os.path.join(BUILD, "port-%s.initrd" % arch)
    with open(ird, "wb") as f:
        f.write(mkinitrd([("root.elf", open(os.path.join(tdir, "kura_ptest"), "rb").read())]))
    cmd = [qemu_bin] + margs + ["-m", "512", "-smp", "1", "-nographic", "-no-reboot", "-kernel", os.path.join(kdir, "kura_kernel"),
                                "-device", "loader,file=%s,addr=0x%x,force-raw=on" % (ird, addr)]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=int(os.environ.get("KURA_TIMEOUT", "180")))
        out = r.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") + "\nkura: QEMU timed out\n"
    with open(os.path.join(BUILD, "port-%s.log" % arch), "w") as f:
        f.write(out)
    print(out[out.find("kura: Kura microkernel"):] if "kura: Kura microkernel" in out else out)
    ok = "PTEST: ALL PASSED" in out and "user page tables: check OK: 0 " in out and "FAIL" not in out and "KURA PANIC" not in out
    print("\nkura: LR-10 port (%s)" % arch, "PASSED" if ok else "FAILED")
    return ok


def mkinitrd(files):
    """files: [(名前, 内容)]。各ファイルを 4 KiB 境界に置く"""
    n = len(files)
    hdr = 16 + 64 * n
    off = (hdr + 4095) & ~4095
    entries, blobs = [], []
    for name, data in files:
        nb = name.encode()
        assert len(nb) < 48
        entries.append(nb.ljust(48, b"\0") + struct.pack("<QQ", off, len(data)))
        blobs.append((off, data))
        off = (off + len(data) + 4095) & ~4095
    out = bytearray(off)
    out[0:16] = struct.pack("<QII", 0x44524E494152554B, n, 0)
    for i, e in enumerate(entries):
        out[16 + 64 * i:16 + 64 * (i + 1)] = e
    for o, d in blobs:
        out[o:o + len(d)] = d
    return bytes(out)


def mmap_pattern():
    """hello.c が MAP_SHARED のマップだけで書いたファイル（/data/mmap.txt）の中身"""
    b = bytearray(ord("a") + i % 26 for i in range(9000))
    b[0:12] = b"sHAred write"
    b[100:110] = b"via-pwrite"
    b[200] = ord("C")
    b[5000] = ord("Z")
    return bytes(b)


def build_linux_test(name="hello"):
    """Linux 互換レイヤの試験用プログラム（libc なしの静的 x86-64 Linux 実行ファイル）"""
    out = os.path.join(BUILD, name + "-linux")
    os.makedirs(BUILD, exist_ok=True)
    sh(["clang", "--target=x86_64-linux-gnu", "-static", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-O2", "-fno-pic", "-Wl,--build-id=none", "-o", out, os.path.join(KURA, "tests", "linux", name + ".c")])
    return out


def build_dyn_tests():
    """動的リンクの試験（FR-25）：同じ C のプログラムを musl と glibc で動的リンクし（PIE）、動的リンカと libc を initrd の lib/・lib64/ に入れる。
    互換レイヤは PT_INTERP の動的リンカを /lib・/lib64（ファイルサーバが署名済みの initrd から読取専用で出す）から読み込む"""
    src = os.path.join(KURA, "tests", "linux", "dyn.c")
    musl = os.path.join(BUILD, "dyn-musl")
    glibc = os.path.join(BUILD, "dyn-glibc")
    os.makedirs(BUILD, exist_ok=True)
    sh(["musl-gcc", "-O2", "-Wl,--build-id=none", "-o", musl, src])
    sh(["gcc", "-O2", "-o", glibc, src])
    rd = lambda p: open(os.path.realpath(p), "rb").read()
    return [("bin/dyn-musl", rd(musl)), ("bin/dyn-glibc", rd(glibc)),
            ("lib/ld-musl-x86_64.so.1", rd("/lib/ld-musl-x86_64.so.1")),
            ("lib64/ld-linux-x86-64.so.2", rd("/lib64/ld-linux-x86-64.so.2")),
            ("lib/x86_64-linux-gnu/libc.so.6", rd("/lib/x86_64-linux-gnu/libc.so.6"))]


# 本物の nginx（T-12、FR-25）。Ubuntu のアーカイブにある上流の tar（nginx.org の配布物と同じもの）を SHA-256 で確かめて使う
NGINX_VERSION = "1.24.0"
NGINX_URL = "http://archive.ubuntu.com/ubuntu/pool/main/n/nginx/nginx_%s.orig.tar.gz" % NGINX_VERSION
NGINX_SHA256 = "77a2541637b92a621e3ee76776c8b7b40cf6d707e69ba53a940283e30ff2f55d"


# musl で静的リンク。書く場所は /data だけ、設定は /srv/etc（署名済み initrd）。PCRE と zlib を使う機能は外す
NGINX_CONFIGURE = ["--with-cc=musl-gcc", "--with-ld-opt=-static",
                   "--prefix=/data", "--conf-path=/srv/etc/nginx.conf", "--error-log-path=stderr", "--pid-path=/data/nginx.pid",
                   "--http-log-path=/data/nginx-access.log", "--http-client-body-temp-path=/data/nginx-client_body",
                   "--http-proxy-temp-path=/data/nginx-proxy", "--http-fastcgi-temp-path=/data/nginx-fastcgi",
                   "--http-uwsgi-temp-path=/data/nginx-uwsgi", "--http-scgi-temp-path=/data/nginx-scgi",
                   "--without-http_rewrite_module", "--without-http_gzip_module", "--without-pcre"]


def build_nginx():
    """nginx を musl-gcc で静的リンクしてビルドする（build/nginx-linux-<設定のハッシュ>）。fork を使わない 1 プロセスの設定で動かす"""
    out = os.path.join(BUILD, "nginx-linux-" + hashlib.sha256(repr(NGINX_CONFIGURE).encode()).hexdigest()[:12])
    if os.path.exists(out):
        return out
    src = os.path.join(BUILD, "nginx-src")
    tar = os.path.join(src, "nginx-%s.tar.gz" % NGINX_VERSION)
    os.makedirs(src, exist_ok=True)
    if not os.path.exists(tar):
        import urllib.request
        print("kura: downloading " + NGINX_URL)
        data = urllib.request.urlopen(NGINX_URL, timeout=120).read()
        if hashlib.sha256(data).hexdigest() != NGINX_SHA256:
            sys.exit("kura: nginx source checksum mismatch")
        open(tar, "wb").write(data)
    elif hashlib.sha256(open(tar, "rb").read()).hexdigest() != NGINX_SHA256:
        sys.exit("kura: nginx source checksum mismatch (%s)" % tar)
    tree = os.path.join(src, "nginx-" + NGINX_VERSION)
    shutil.rmtree(tree, ignore_errors=True)
    sh(["tar", "-xzf", tar, "-C", src])
    # musl には crypt.h がない（crypt は unistd.h にある）。auth_basic のために nginx が include するだけ
    shim = os.path.join(src, "shim")
    os.makedirs(shim, exist_ok=True)
    open(os.path.join(shim, "crypt.h"), "w").write("#include <unistd.h>\n")
    bdir = os.path.join(src, "objs")
    # 設定とビルドの出力は長いのでファイルに残す（失敗したら build/nginx-src/build.log を見る）
    log = open(os.path.join(src, "build.log"), "w")
    def run(cmd):
        if subprocess.run(cmd, cwd=tree, stdout=log, stderr=subprocess.STDOUT).returncode != 0:
            sys.exit("kura: nginx build failed (see %s)" % log.name)
    run(["sh", "./configure", "--builddir=" + bdir, "--with-cc-opt=-O2 -I" + shim] + NGINX_CONFIGURE)
    run(["make", "-j%d" % (os.cpu_count() or 2)])
    sh(["strip", "-o", out, os.path.join(bdir, "nginx")])
    return out


def nginx_policy(text):
    """test-nginx のポリシー：httpd サーバで httpd-linux の代わりに nginx を動かす。
    ファイルサーバの badge は /srv/www・/srv/etc の読取と /data の読み書き（0x3007）、待受は 80 番だけのまま"""
    i = text.index('name = "httpd"')
    j = text.index("[[server]]", i)
    sect = text[i:j]
    new = sect.replace('linux_app = "httpd-linux"', 'linux_app = "nginx-linux"').replace('badge = 0x1001 }', 'badge = 0x3007 }')
    assert new != sect and "0x3007" in new
    return text[:i] + new + text[j:]


def big_file():
    """HTTP の試験に使う大きなファイル（256 KiB、決まった内容）"""
    return bytes((i * 7 + (i >> 9)) % 251 for i in range(256 * 1024))


FUZZ_SERVER = """
# ファジング（tools/kura.py test-fuzz だけ）：syscall・invocation・IPC を乱数で出す。結合テスト（ktest）の代わりに動く
[[server]]
name = "fuzz"
image = "fuzz.elf"
priority = 100
budget_us = 8000
period_us = 10000
memory_mib = 16
core = 3
test_privileges = true
caps = [
  { to = "fs",    kind = "endpoint", rights = "W", badge = 0x3003 },
  { to = "net",   kind = "endpoint", rights = "W", badge = 0 },
  { to = "keys",  kind = "endpoint", rights = "W", badge = 1 },
  { to = "audit", kind = "endpoint", rights = "W", badge = 99 },
  { to = "root",  kind = "endpoint", rights = "W" },
  { to = "linux", kind = "endpoint", rights = "W" },
  { to = "fs",    kind = "endpoint", rights = "W", badge = 0x1001 },
]
"""


def fuzz_policy(text):
    """ファジング用のポリシー：ktest を fuzz に、hello-linux を fuzz-linux に置き換える（他のサーバはそのまま）"""
    i = text.index('[[server]]\nname = "ktest"')
    j = text.rfind("\n# ", 0, i)
    head = text[:j if j > 0 and "[[server]]" not in text[j:i] else i]
    return head.replace('linux_app = "hello-linux"', 'linux_app = "fuzz-linux"') + FUZZ_SERVER


def indirect_branches(elf):
    """カーネルの間接分岐（call *・jmp *）を数える（Spectre v2、SR-06：retpoline でビルドし、間接分岐を置かない）"""
    tool = shutil.which("objdump") or shutil.which("llvm-objdump")
    if tool is None:
        sys.exit("kura: objdump not found (needed to check the kernel for indirect branches)")
    out = subprocess.run([tool, "-d", "--no-show-raw-insn", elf], capture_output=True, text=True, check=True).stdout
    return [l.strip() for l in out.splitlines() if re.search(r"\b(call|jmp)q?\s+\*", l)]


def msi_check(out):
    """SR-03：ドライバが出させた偽の MSI（他のデバイスの項目・作られていない項目）が 1 つも届かず、デバイスは送信を終えた（割込みを出そうとした）か。
    互換形式は実機では拒否されるが、QEMU の intel-iommu は互換形式を通す（CFI を実装していない）ため数えない"""
    m = re.search(r"vnet: test: forged MSIs: compatibility format (\d+) delivered \(sent (\d+)\), another device's remapping entry (\d+) delivered \(sent (\d+)\), missing entry (\d+) delivered \(sent (\d+)\)", out)
    ok = m is not None and m.group(3) == "0" and m.group(5) == "0" and int(m.group(4)) > 0 and int(m.group(6)) > 0
    print("MSI-CHECK:", "PASS" if ok else "FAIL", m.group(0) if m else "no result from the driver")
    return ok


def ring_check(out, app):
    """Linux 互換レイヤの TCP の接続が共有リング（ゼロコピー）で運ばれたか（終了時の統計を見る）"""
    m = re.search(app + r" exited with status \d+ \(.*shared ring: (\d+) connection\(s\), (\d+) bytes in, (\d+) bytes out, (\d+) notification", out)
    ok = m is not None and int(m.group(1)) > 0 and int(m.group(2)) > 0 and int(m.group(3)) > 0
    print("RING-CHECK:", "PASS" if ok else "FAIL", app, ("%s connection(s), %s bytes in, %s bytes out, %s notification(s) through the shared ring" % m.groups()) if m else "no statistics")
    return ok


def udp_ring_check(out, app):
    """Linux 互換レイヤの UDP のデータグラムが共有リングで運ばれたか（終了時の統計を見る）"""
    m = re.search(app + r" exited with status \d+ \(.*UDP (\d+) datagram\(s\) sent, (\d+) received\)", out)
    ok = m is not None and int(m.group(1)) > 0 and int(m.group(2)) > 0
    print("UDP-RING-CHECK:", "PASS" if ok else "FAIL", app, ("%s datagram(s) sent and %s received through the shared ring" % m.groups()) if m else "no statistics")
    return ok


def elf_cet(path):
    """ELF の GNU property（PT_GNU_PROPERTY の NT_GNU_PROPERTY_TYPE_0、GNU_PROPERTY_X86_FEATURE_1_AND）の IBT・SHSTK の旗と、
    入口の最初の 4 バイトが ENDBR64 か"""
    d = open(path, "rb").read()
    entry, phoff = struct.unpack_from("<QQ", d, 24)
    phentsize, phnum = struct.unpack_from("<HH", d, 54)
    feat, endbr = 0, False
    for i in range(phnum):
        typ, flags, off, va, pa, fsz, msz, al = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phentsize)
        if typ == 1 and va <= entry < va + fsz:
            endbr = d[off + entry - va: off + entry - va + 4] == b"\xf3\x0f\x1e\xfa"
        if typ == 0x6474e553:
            p, end = off, off + fsz
            while p + 12 <= end:
                namesz, descsz, ntype = struct.unpack_from("<III", d, p)
                name = d[p + 12:p + 12 + namesz]
                q = p + 12 + namesz
                q = (q + al - 1) & ~(al - 1) if al > 1 else q
                if ntype == 5 and name == b"GNU\0":
                    r = q
                    while r + 8 <= q + descsz:
                        pt, pdsz = struct.unpack_from("<II", d, r)
                        if pt == 0xc0000002 and pdsz >= 4:
                            feat |= struct.unpack_from("<I", d, r + 8)[0]
                        r += 8 + ((pdsz + 7) & ~7)
                p = q + descsz
                p = (p + al - 1) & ~(al - 1) if al > 1 else p
    return feat, endbr


def cet_check():
    """SR-05：ユーザのプログラムはすべて IBT・SHSTK の GNU property を持ち、入口が ENDBR64。カーネルはシステムコール・割込みの入口が
    ENDBR64（カーネルの IBT（S_CET）では、これらが間接分岐の行き先になる）"""
    bad = []
    for name, d in PROGRAMS:
        if name == "linux.elf":
            continue  # Linux 互換レイヤは CET なしの Linux のプログラム（musl）を同じスレッドで動かすので、CET を宣言しない
        path = os.path.join(KURA, d, "target", "release", "kura_" + os.path.basename(d))
        feat, endbr = elf_cet(path)
        if feat & 3 != 3 or not endbr:
            bad.append("%s (property %#x, entry %s)" % (name, feat, "endbr64" if endbr else "no endbr64"))
    kelf = os.path.join(KURA, "kernel", "target", "release", "kura_kernel")
    tool = shutil.which("objdump") or shutil.which("llvm-objdump")
    out = subprocess.run([tool, "-d", "--no-show-raw-insn", kelf], capture_output=True, text=True, check=True).stdout
    # 入口の記号（同じアドレスに別名があることがあるので、nm のアドレスで探す）
    syms = {}
    for l in subprocess.run(["nm", kelf], capture_output=True, text=True, check=True).stdout.splitlines():
        f = l.split()
        if len(f) == 3 and re.fullmatch(r"kura_syscall_entry|isr\d+", f[2]):
            syms[int(f[0], 16)] = f[2]
    first = {}
    for l in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(.*)$", l)
        if m:
            a = int(m.group(1), 16)
            if a in syms and syms[a] not in first:
                first[syms[a]] = m.group(2).startswith("endbr64")
    missing = [k for k, v in first.items() if not v]
    if "kura_syscall_entry" not in first or len(first) < 33 or missing:
        bad.append("kernel entry stubs without endbr64: %s (%d found)" % (", ".join(missing[:5]) or "-", len(first)))
    if bad:
        return "CET-CHECK: FAIL " + "; ".join(bad)
    return "CET-CHECK: PASS %d Kura ELFs have IBT+SHSTK properties and ENDBR64 entries (Linux compat excluded); kernel has %d ENDBR64 entry stubs" % (len(PROGRAMS) - 1, len(first))


def check_indirect(elf):
    found = indirect_branches(elf)
    if found:
        print("\n".join(found[:20]))
        return "INDIRECT-CHECK: FAIL %d indirect branch(es) in the kernel" % len(found)
    return "INDIRECT-CHECK: PASS no indirect call or jmp in the kernel (retpoline build, Spectre v2)"


def check_cap():
    """LR-05：ケイパビリティを複製する操作がカーネルにないことを、ソースで確かめる"""
    import glob
    errs = []
    types = open(os.path.join(KURA, "kernel/src/object/types.tsr")).read()
    m = re.search(r"(@derive\([^)]*\)\s*)?(@repr\(C\)\s*)?(@derive\([^)]*\)\s*)?pub struct Cap \{", types)
    if not m:
        errs.append("struct Cap not found")
    elif m.group(1) or m.group(3):
        errs.append("Cap has a derive (Clone / Copy)")
    # Cap の中身を直に組み立てるのは null・new・take の 3 か所だけ（他はすべて Cap.new か derive を通る）
    lits = []
    for f in glob.glob(os.path.join(KURA, "kernel/**/*.tsr"), recursive=True):
        # 移植（kernel/port）の src/ の多くは kernel/src へのシンボリックリンク：同じファイルを二度数えない
        if "/target/" in f or (os.path.realpath(f) != os.path.abspath(f) and os.path.realpath(f).startswith(os.path.join(KURA, "kernel") + os.sep)):
            continue
        for i, l in enumerate(open(f).read().split("\n")):
            if re.search(r"\bCap \{ *w0", l):
                lits.append("%s:%d" % (os.path.relpath(f, KURA), i + 1))
            if re.search(r"\.dup\(\)|fn dup\(", l):
                errs.append("dup at %s:%d" % (os.path.relpath(f, KURA), i + 1))
    if len(lits) != 3 or any(not x.startswith("kernel/src/object/types.tsr") for x in lits):
        errs.append("Cap built from its words outside null/new/take: " + ", ".join(lits))
    # CapView から Cap を作る操作がない
    v = re.search(r"impl CapView \{(.*?)\n\}", types, re.S)
    if not v or re.search(r"->\s*Cap\b", v.group(1)):
        errs.append("CapView can be turned back into a Cap")
    if errs:
        return "CAP-CHECK: FAIL " + "; ".join(errs)
    return "CAP-CHECK: PASS Cap has no Copy / Clone and no dup(); reading uses CapView, moving uses take() (LR-05)"


def build(tamper=False, fuzz=False, nginx=False, stress=0):
    k = key()
    kernel = os.path.join(build_pkg("kernel"), "kura_kernel")
    loader = os.path.join(build_pkg("boot"), "kura_boot.efi")
    files = []
    for name, d in PROGRAMS:
        files.append((name, open(os.path.join(build_pkg(d), "kura_" + os.path.basename(d)), "rb").read()))
    # ファジングのサーバは毎回ビルドだけする（壊れていないことを確かめる）。initrd に入れるのは test-fuzz のときだけ
    fuzz_elf = open(os.path.join(build_pkg("tests/fuzz"), "kura_fuzz"), "rb").read()
    if fuzz:
        files.append(("fuzz.elf", fuzz_elf))
        files.append(("fuzz-linux", open(build_linux_test("fuzz"), "rb").read()))
    for name, p in EXTRA:
        data = open(os.path.join(KURA, p), "rb").read()
        if fuzz and name == "policy.toml":
            data = fuzz_policy(data.decode()).encode()
        if nginx and name == "policy.toml":
            data = nginx_policy(data.decode()).encode()
        files.append((name, data))
    files.append(("hello-linux", open(build_linux_test(), "rb").read()))
    files.append(("httpd-linux", open(build_linux_test("httpd"), "rb").read()))
    files += build_dyn_tests()
    files.append(("www/big.bin", big_file()))
    if stress:
        # test-ipc-stress：ktest が P-1 の往復を stress 回ずつ繰り返す
        files.append(("www/ktest-stress", b"%d\n" % stress))
    if nginx:
        files.append(("nginx-linux", open(build_nginx(), "rb").read()))
        files.append(("etc/nginx.conf", open(os.path.join(KURA, "rootfs", "etc", "nginx.conf"), "rb").read()))
        files.append(("etc/bye.txt", b"bye\n"))
    initrd = mkinitrd(files)
    kimg = open(kernel, "rb").read()
    signed = struct.pack("<QQ", 0x3147495341525548 if False else 0x314749534152554B, IMAGE_VERSION) + hashlib.sha256(kimg).digest() + hashlib.sha256(initrd).digest()
    sig = signed + k.sign(signed)
    assert len(sig) == 144
    if tamper:
        # 署名した後で root task のイメージを1バイト書き換える（未署名の root task を模す）
        b = bytearray(initrd)
        b[-1] ^= 0xFF
        b[4096 + 100] ^= 0x01
        initrd = bytes(b)
    esp = os.path.join(BUILD, "esp")
    shutil.rmtree(esp, ignore_errors=True)
    os.makedirs(os.path.join(esp, "EFI", "BOOT"))
    os.makedirs(os.path.join(esp, "kura"))
    # ブートローダは常に Secure Boot の db の鍵で署名する（Secure Boot なしの OVMF でも署名は無視されて動く）
    open(os.path.join(esp, "EFI", "BOOT", "BOOTX64.EFI"), "wb").write(sign_loader(open(loader, "rb").read()))
    shutil.copy(kernel, os.path.join(esp, "kura", "kernel.elf"))
    open(os.path.join(esp, "kura", "initrd.img"), "wb").write(initrd)
    open(os.path.join(esp, "kura", "boot.sig"), "wb").write(sig)
    open(os.path.join(esp, "kura", "machine.key"), "wb").write(machine_key())
    if not tamper:
        # 起動イメージの各ファイルの SHA-256（配布するイメージと、ソースからビルドし直したものを比べるのに使う。LR-11）
        write_manifest(esp, os.path.join(BUILD, "SHA256SUMS"))
    print("kura: image ready: kernel %d bytes, initrd %d bytes (%d files)" % (len(kimg), len(initrd), len(files)))


# ---------------- 再現可能ビルドの検証（LR-11） ----------------
# 起動イメージ（ESP）のうち、ソースから決まるもの。machine.key は機械ごとの秘密なので含めない
ESP_FILES = ["EFI/BOOT/BOOTX64.EFI", "kura/kernel.elf", "kura/initrd.img", "kura/boot.sig"]
SIG_BODY = 80  # boot.sig の署名される部分（magic・版・kernel.elf と initrd.img の SHA-256）。残り 64 バイトが Ed25519 の署名


def initrd_entries(img):
    """initrd の中身 [(名前, 内容)]（mkinitrd の逆）"""
    magic, n, _ = struct.unpack_from("<QII", img, 0)
    if magic != 0x44524E494152554B:
        return []
    out = []
    for i in range(n):
        e = img[16 + 64 * i:16 + 64 * (i + 1)]
        off, ln = struct.unpack_from("<QQ", e, 48)
        out.append((e[:48].rstrip(b"\0").decode(), img[off:off + ln]))
    return out


def image_manifest(esp):
    """ESP の各ファイルと initrd の各ファイルの SHA-256（sha256sum の形式の行）"""
    lines = []
    for f in ESP_FILES:
        lines.append("%s  %s" % (hashlib.sha256(open(os.path.join(esp, f), "rb").read()).hexdigest(), f))
    for name, data in initrd_entries(open(os.path.join(esp, "kura", "initrd.img"), "rb").read()):
        lines.append("%s  initrd:%s" % (hashlib.sha256(data).hexdigest(), name))
    return lines


def expected_pcr9(esp):
    """起動イメージから予測される PCR 9（ブートローダが kernel.elf・initrd.img・boot.sig の SHA-256 を順に記録する。SR-08）。
    再現できたイメージなら、動いている機械の PCR 9（TPM の Quote）と比べられる"""
    pcr = bytes(32)
    for f in ("kernel.elf", "initrd.img", "boot.sig"):
        pcr = hashlib.sha256(pcr + hashlib.sha256(open(os.path.join(esp, "kura", f), "rb").read()).digest()).digest()
    return pcr.hex()


def write_manifest(esp, path):
    open(path, "w").write("\n".join(image_manifest(esp)) + "\n")


def compare_images(mine, theirs):
    """2 つの ESP を比べる。戻り値は (一致したか, 結果の行)。boot.sig は署名される部分を比べ、署名は開発用の鍵の公開鍵で検証する
    （署名の鍵を持たない第三者でも検証できる。Ed25519 の署名は決定的なので、同じ鍵なら署名も一致する）"""
    ok = True
    lines = []
    for f in ESP_FILES:
        a = open(os.path.join(mine, f), "rb").read()
        tp = os.path.join(theirs, f)
        if not os.path.exists(tp):
            lines.append("REPRO: FAIL %s missing" % f)
            ok = False
            continue
        b = open(tp, "rb").read()
        if f == "kura/boot.sig":
            same = a[:SIG_BODY] == b[:SIG_BODY]
            sig_ok = False
            try:
                key().public_key().verify(b[SIG_BODY:], b[:SIG_BODY])
                sig_ok = True
            except Exception:
                pass
            lines.append("REPRO: %s %s (signed body %s, signature %s)" % ("same" if same and sig_ok else "DIFF", f,
                         "identical" if same else "differs", "valid" if sig_ok else "INVALID"))
            ok = ok and same and sig_ok
            continue
        if a == b:
            lines.append("REPRO: same %s (%d bytes, sha256 %s)" % (f, len(a), hashlib.sha256(a).hexdigest()[:16]))
            continue
        ok = False
        at = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
        lines.append("REPRO: DIFF %s (%d vs %d bytes, first difference at offset %#x)" % (f, len(a), len(b), at))
        if f == "kura/initrd.img":
            ea, eb = dict(initrd_entries(a)), dict(initrd_entries(b))
            for name in sorted(set(ea) | set(eb)):
                if ea.get(name) != eb.get(name):
                    lines.append("REPRO:   initrd:%s differs" % name)
    return ok, lines


def clean_copy(dst):
    """作業ツリーの、git が追跡しているファイルだけを dst に写す（ビルドの結果・target・鍵は写さない）。
    署名の鍵（keys/dev_ed25519.pem）だけは写す：同じ鍵で署名して boot.sig まで比べるため"""
    files = subprocess.run(["git", "ls-files", "-z"], cwd=KURA, capture_output=True, check=True).stdout.split(b"\0")
    for f in files:
        if not f:
            continue
        rel = f.decode()
        src = os.path.join(KURA, rel)
        if not os.path.isfile(src):
            continue
        os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
        shutil.copy2(src, os.path.join(dst, rel))
    os.makedirs(os.path.join(dst, "keys"), exist_ok=True)
    shutil.copy(KEY, os.path.join(dst, "keys", "dev_ed25519.pem"))
    shutil.copy(FW_VENDOR_KEY, os.path.join(dst, "keys", "fw_vendor_ed25519.pem"))
    # Secure Boot の db の鍵も写す：同じ鍵で署名したブートローダ（RSA PKCS#1 v1.5 は決定的）まで比べるため
    shutil.copytree(SB_KEYS, os.path.join(dst, "keys", "secureboot"), dirs_exist_ok=True)


def rebuild_elsewhere(dst, env_extra, umask):
    """dst に写したソースから、別の環境（場所・時刻帯・言語・umask・SOURCE_DATE_EPOCH）でビルドし、ESP の場所を返す"""
    shutil.rmtree(dst, ignore_errors=True)
    clean_copy(dst)
    env = dict(os.environ)
    env.update(env_extra)
    env["TSR"] = TSR
    log = os.path.join(BUILD, "repro-%s.log" % os.path.basename(os.path.dirname(dst)))
    with open(log, "w") as lf:
        r = subprocess.run(["sh", "-c", "umask %s && exec python3 tools/kura.py build" % umask], cwd=dst, env=env, stdout=lf, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        sys.exit("kura: rebuild in %s failed (log: %s)" % (dst, log))
    return os.path.join(dst, "build", "esp")


# 2 回目以降のビルドで変える環境：ビルドの結果がこれらに依存しないこと
REPRO_ENVS = [
    ({"TZ": "UTC", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"}, "022", "a/kura"),
    ({"TZ": "Asia/Tokyo", "LC_ALL": "C.UTF-8", "SOURCE_DATE_EPOCH": "1700000000", "TMPDIR": "/tmp"}, "077", "bb/deeper/kura-copy"),
]


# NUMA の試験（T-13）：4 コア・2 ノード（各 512 MiB）
NUMA_ARGS = ["-object", "memory-backend-ram,size=512M,id=m0", "-object", "memory-backend-ram,size=512M,id=m1",
             "-numa", "node,nodeid=0,cpus=0-1,memdev=m0", "-numa", "node,nodeid=1,cpus=2-3,memdev=m1"]


DISK = os.path.join(BUILD, "disk.img")
DISK_MIB = 64


TPM_DIR = os.path.join(BUILD, "tpm")


def use_tpm():
    """TPM（swtpm）を付けるか。KURA_TPM=0 で外す"""
    return os.environ.get("KURA_TPM", "1") != "0" and shutil.which("swtpm") is not None


# 遠隔証明の「別の名前の資格情報は開かない」検査は TPM の辞書攻撃の失敗回数を 1 つ増やす（swtpm は 3 回で締め出す）ので、
# TPM を新しくした後の最初の起動でだけ行う
ATTEST_NEGATIVE = True


# TPM の製造者の代わりの CA（swtpm_localca）。根の CA と、EK の証明書に署名する中間の CA を最初の new_tpm で作り、以後も使う
TPM_CA_DIR = os.path.join(BUILD, "tpm-ca")


def use_ek_cert():
    """TPM を製造するとき EK の証明書を入れられるか（swtpm_setup と swtpm_localca、swtpm-tools）"""
    return use_tpm() and shutil.which("swtpm_setup") is not None and shutil.which("swtpm_localca") is not None


def new_tpm():
    """TPM を工場出荷の状態に戻す（封印した鍵・版の記録・ディスクのカウンタを消す）。swtpm-tools があれば、本物の TPM と同じく
    製造の工程で EK を作り、製造者（の代わりの CA）が署名した EK の証明書を NV 0x01C00002 に入れる"""
    global ATTEST_NEGATIVE
    shutil.rmtree(TPM_DIR, ignore_errors=True)
    ATTEST_NEGATIVE = True
    if not use_ek_cert():
        return
    os.makedirs(TPM_DIR)
    os.makedirs(TPM_CA_DIR, exist_ok=True)
    ca_conf = os.path.join(TPM_CA_DIR, "swtpm-localca.conf")
    with open(ca_conf, "w") as f:
        f.write("statedir = %s\nsigningkey = %s\nissuercert = %s\ncertserial = %s\n" % (
            TPM_CA_DIR, os.path.join(TPM_CA_DIR, "signkey.pem"),
            os.path.join(TPM_CA_DIR, "issuercert.pem"), os.path.join(TPM_CA_DIR, "certserial")))
    opts = os.path.join(TPM_CA_DIR, "swtpm-localca.options")
    with open(opts, "w") as f:
        f.write("--platform-manufacturer Kura\n--platform-version 1.0\n--platform-model QEMU\n")
    setup_conf = os.path.join(TPM_CA_DIR, "swtpm_setup.conf")
    with open(setup_conf, "w") as f:
        f.write("create_certs_tool = %s\ncreate_certs_tool_config = %s\ncreate_certs_tool_options = %s\n" % (
            shutil.which("swtpm_localca"), ca_conf, opts))
    # PCR のバンクは swtpm の既定（SHA-1 と SHA-256）のまま。EK は TCG の既定のテンプレート（TPM サーバが CreatePrimary で作るものと同じ鍵）
    r = subprocess.run(["swtpm_setup", "--tpm2", "--tpmstate", TPM_DIR, "--create-ek-cert", "--pcr-banks", "sha1,sha256",
                        "--config", setup_conf], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        sys.exit("kura: swtpm_setup failed:\n" + r.stdout)


def ek_cas():
    """遠隔証明で信頼する TPM の製造者の CA（EK の証明書を入れていなければ None：EK の証明書は確かめない）"""
    issuer = os.path.join(TPM_CA_DIR, "issuercert.pem")
    root = os.path.join(TPM_CA_DIR, "swtpm-localca-rootca-cert.pem")
    if not use_ek_cert() or not os.path.exists(issuer):
        return None
    import attest
    return attest.load_cas([issuer, root] if os.path.exists(root) else [issuer])


def start_swtpm():
    """swtpm（TPM 2.0 のエミュレータ）を起動し、QEMU に渡す引数を返す。状態は build/tpm に残る（再起動をまたぐ）"""
    if not use_tpm():
        return [], None
    os.makedirs(TPM_DIR, exist_ok=True)
    sock = os.path.join(TPM_DIR, "swtpm.sock")
    if os.path.exists(sock):
        os.unlink(sock)
    p = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + TPM_DIR, "--ctrl", "type=unixio,path=" + sock,
                          "--terminate"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(sock):
            break
        time.sleep(0.05)
    return ["-chardev", "socket,id=chrtpm,path=" + sock, "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0"], p


def new_disk():
    """/data のディスク（空の 64 MiB。最初の起動でファイルサーバが KuraFS を作る）。TPM も新しくする（ディスクのカウンタはディスクと対）"""
    os.makedirs(BUILD, exist_ok=True)
    new_tpm()
    with open(DISK, "wb") as f:
        f.truncate(DISK_MIB * 1024 * 1024)


def ktest_pattern():
    """ktest が /data/ktest.bin に書く内容（64 KiB）"""
    return bytes((i * 13 + (i >> 8)) % 256 for i in range(64 * 1024))


# ktest（F-7）が残す /data/large.bin：間接ブロックと二重間接ブロックの境目（(20 + 1024) × 4096 = 4,276,224）をまたぐ 900 バイトと、
# 3 GiB の先の 900 バイト。間は穴（ブロックを割り当てない）
LARGE_AT = ((20 + 1024) * 4096 - 450, 3 * 1024 ** 3 + 12345)
LARGE_END = LARGE_AT[1] + 900
LARGE_HOLE = 2 * 1024 ** 3


def large_pattern():
    return [(p, bytes(((p + k) * 11 + ((p + k) >> 8)) % 256 for k in range(900))) for p in LARGE_AT]


def decrypt_disk(raw):
    """ブロックサーバの形式（servers/blk）のディスクを、機械の秘密から導いた鍵で検証・復号して論理ブロックの並びにする。
    戻り値は（論理イメージ、メッセージ）。検証に失敗すれば論理イメージは None"""
    import hashlib
    import hmac as hm
    import struct
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    def mac_of(key, data):
        return hm.new(key, data, hashlib.sha256).digest()
    storage = mac_of(machine_key(), b"kura storage key v1")
    enc = mac_of(storage, b"kura blk enc")
    mac = mac_of(storage, b"kura blk mac")
    magic, ver, p, n, js, jn, hls, nhl, ms, nm, ds, gen = struct.unpack_from("<12Q", raw, 0)
    if magic != 0x3154_4C42_4152_554B:
        return None, ["DISK-CHECK: FAIL no block-server header"]
    if not hm.compare_digest(mac_of(mac, raw[0:136]), raw[136:168]):
        return None, ["DISK-CHECK: FAIL header MAC mismatch"]
    jcount = struct.unpack_from("<Q", raw, js * 4096 + 16)[0]
    hl = raw[hls * 4096:(hls + nhl) * 4096]
    if hashlib.sha256(hl).digest() != raw[96:128]:
        return None, ["DISK-CHECK: FAIL hash list does not match the header"]
    out = bytearray(n * 4096)
    written = 0
    for m in range(nm):
        mb = raw[(ms + m) * 4096:(ms + m + 1) * 4096]
        if hashlib.sha256(mb).digest() != hl[m * 32:m * 32 + 32]:
            return None, ["DISK-CHECK: FAIL metadata block %d does not match the hash list" % m]
        for e in range(64):
            l = m * 64 + e
            g = struct.unpack_from("<Q", mb, e * 64)[0]
            if g == 0 or l >= n:
                continue
            ct = raw[(ds + l) * 4096:(ds + l + 1) * 4096]
            if not hm.compare_digest(mac_of(mac, struct.pack("<QQ", l, g) + ct), mb[e * 64 + 8:e * 64 + 40]):
                return None, ["DISK-CHECK: FAIL tag mismatch for block %d" % l]
            nonce = struct.pack("<I", 1) + struct.pack("<Q", g) + struct.pack("<I", l)
            out[l * 4096:(l + 1) * 4096] = Cipher(algorithms.ChaCha20(enc, nonce), None).decryptor().update(ct)
            written += 1
    return bytes(out), ["DISK-CHECK: block server: %d of %d blocks written, %d block writes, journal %s, all tags and hashes verified"
                        % (written, n, gen, "empty" if jcount == 0 else "NOT EMPTY")]


def kfs_first_block(img, path):
    """復号した KuraFS の中のファイルの最初のデータブロック（論理ブロック番号）"""
    import struct
    ins = struct.unpack_from("<Q", img, 48)[0]

    def inode(i):
        o = ins * 4096 + i * 128
        size = struct.unpack_from("<Q", img, o + 8)[0]
        return size, struct.unpack_from("<20I", img, o + 24)

    cur = 1
    for part in path.strip("/").split("/"):
        size, direct = inode(cur)
        raw = b"".join(img[b * 4096:(b + 1) * 4096] for b in direct[:(size + 4095) // 4096])[:size]
        nxt = 0
        for k in range(0, len(raw), 64):
            ino = struct.unpack_from("<I", raw, k)[0]
            if ino and raw[k + 8:k + 8 + raw[k + 4]].decode() == part:
                nxt = ino
        cur = nxt
        if not cur:
            return None
    return inode(cur)[1][0]


def tamper_disk(path):
    """ホストでディスクを書き換える：ファイルの最初のデータブロックの暗号文を 1 バイト変える（鍵を持たない攻撃者の想定）"""
    import struct
    raw = bytearray(open(DISK, "rb").read())
    img, _ = decrypt_disk(bytes(raw))
    l = kfs_first_block(img, path)
    ds = struct.unpack_from("<Q", raw, 80)[0]
    off = (ds + l) * 4096 + 123
    raw[off] ^= 0x01
    open(DISK, "wb").write(raw)
    return l


def audit_check(entries, data_of, lookup, out):
    """監査ログ（FR-27、/data/audit）をホストで読み、通し番号の連続とハッシュ鎖（SHA-256）を検証する"""
    import hashlib
    import struct
    d = lookup("/audit")
    if not d:
        out.append("AUDIT-CHECK: FAIL no /data/audit")
        return False
    recs = []
    files = sorted((n, i) for n, i in entries(d) if len(n) == 20 and n.endswith(".log"))
    for name, ino in files:
        first = int(name[:16], 16)
        data = data_of(ino)
        for k in range(len(data) // 128):
            r = data[k * 128:(k + 1) * 128]
            seq = struct.unpack_from("<Q", r, 0)[0]
            if seq != first + k:
                out.append("AUDIT-CHECK: FAIL %s: record %d has sequence number %d" % (name, k, seq))
                return False
            recs.append(r)
    if not recs:
        out.append("AUDIT-CHECK: FAIL no records")
        return False
    prev = bytes(32) if struct.unpack_from("<Q", recs[0], 0)[0] == 0 else None
    expect = None
    boots = []
    kinds = {}
    for r in recs:
        seq, boot, t, src, kind, a, b, magic = struct.unpack_from("<8Q", r, 0)
        if magic != 0x3144_5541_4152_554B or (expect is not None and seq != expect):
            out.append("AUDIT-CHECK: FAIL bad record at sequence number %d" % seq)
            return False
        if prev is not None and hashlib.sha256(prev + r[0:64]).digest() != r[64:96]:
            out.append("AUDIT-CHECK: FAIL hash chain broken at sequence number %d" % seq)
            return False
        if boots and boot < boots[-1]:
            out.append("AUDIT-CHECK: FAIL boot number goes back at sequence number %d" % seq)
            return False
        if not boots or boots[-1] != boot:
            boots.append(boot)
        kinds[kind] = kinds.get(kind, 0) + 1
        prev = r[64:96]
        expect = seq + 1
    first = struct.unpack_from("<Q", recs[0], 0)[0]
    out.append("AUDIT-CHECK: %d records in %d file(s), seq %d..%d, boots %s, %d log start(s), %d lost record(s), hash chain verified"
               % (len(recs), len(files), first, expect - 1, ",".join(map(str, boots)), kinds.get(10, 0), kinds.get(9, 0)))
    out.append("AUDIT-CHECK: PASS")
    return True


def disk_check():
    """QEMU の終了後、ディスクをホストで読む：ブロックサーバの暗号と改ざん検知を検証して復号し、平文がディスクに出ていないこと、
    KuraFS のゲストが書いたファイルとブロックの使用状況を確かめる"""
    import struct
    raw = open(DISK, "rb").read()
    img, out = decrypt_disk(raw)
    if img is None:
        return out
    leak = b"written by a static Linux binary" in raw
    out.append("DISK-CHECK: plaintext on the raw disk: %s" % ("FOUND (not encrypted!)" if leak else "none"))
    if leak:
        out.append("DISK-CHECK: FAIL")
        return out
    magic, ver, nb, ni, bms, bmn, ins, inn, data = struct.unpack_from("<9Q", img, 0)
    if magic != 0x31305346_4152554B:
        return ["DISK-CHECK: FAIL no KuraFS on the disk"]

    def blk(b):
        return img[b * 4096:(b + 1) * 4096]

    def inode(i):
        o = ins * 4096 + i * 128
        t, nl, size, mt = struct.unpack_from("<IIQQ", img, o)
        direct = struct.unpack_from("<20I", img, o + 24)
        ind, dind = struct.unpack_from("<II", img, o + 104)
        return t, size, direct, ind, dind

    def table(b):
        return struct.unpack_from("<1024I", blk(b))

    def blocks_of(i):
        """ファイルのブロック：{ファイルの中の番号: ディスクのブロック}（穴は含まない）と、番号の表のブロック。
        20 個の直接、間接ブロックの 1024 個、二重間接ブロック → 1024 個の間接ブロック → 各 1024 個"""
        t, size, direct, ind, dind = inode(i)
        n = (size + 4095) // 4096
        res = {k: b for k, b in enumerate(direct[:min(n, 20)]) if b}
        meta = []
        if ind:
            meta.append(ind)
            res.update({20 + k: b for k, b in enumerate(table(ind)[:max(0, n - 20)]) if b})
        if dind:
            meta.append(dind)
            for j, t1 in enumerate(table(dind)):
                first = 1044 + j * 1024
                if t1 and first < n:
                    meta.append(t1)
                    res.update({first + k: b for k, b in enumerate(table(t1)[:n - first]) if b})
        return res, meta

    def read_at(i, pos, n):
        size = inode(i)[1]
        bl, _ = blocks_of(i)
        out = bytearray()
        end = min(pos + n, size)
        while pos < end:
            k, o = divmod(pos, 4096)
            m = min(4096 - o, end - pos)
            out += blk(bl[k])[o:o + m] if k in bl else bytes(m)
            pos += m
        return bytes(out)

    def data_of(i):
        return read_at(i, 0, inode(i)[1])

    def entries(d):
        raw = data_of(d)
        for k in range(0, len(raw), 64):
            ino = struct.unpack_from("<I", raw, k)[0]
            if ino:
                yield raw[k + 8:k + 8 + raw[k + 4]].decode(), ino

    def lookup(path):
        cur = 1
        for part in path.strip("/").split("/"):
            cur = dict(entries(cur)).get(part, 0)
            if not cur:
                return 0
        return cur

    expect = {"/linux.txt": b"written by a static Linux binary on Kura\n", "/ktest.bin": ktest_pattern(),
              "/journal.txt": b"committed to the journal before the crash\n", "/mmap.txt": mmap_pattern()}
    ok = True
    for p, want in expect.items():
        i = lookup(p)
        got = data_of(i) if i else None
        good = got == want
        ok &= good
        out.append("DISK-CHECK: /data%s %s (%s bytes)" % (p, "ok" if good else "MISMATCH", len(got) if got is not None else "missing"))
    # 大きなファイル（二重間接ブロック）：穴をはさんだ 2 か所の内容と大きさ
    i = lookup("/large.bin")
    if i:
        size = inode(i)[1]
        good = size == LARGE_END and all(read_at(i, p, len(want)) == want for p, want in large_pattern())
        good &= read_at(i, LARGE_HOLE, 4096) == bytes(4096)
        ok &= good
        out.append("DISK-CHECK: /data/large.bin %s (%d bytes, %d blocks allocated)" % ("ok" if good else "MISMATCH", size, len(blocks_of(i)[0])))
    else:
        ok = False
        out.append("DISK-CHECK: /data/large.bin missing")
    # シンボリックリンク（ktest の F-10 が残す）：種別 3、行き先はデータブロック、モードの欄は既定（0）
    i = lookup("/ktest.lnk")
    good = bool(i) and inode(i)[0] == 3 and data_of(i) == b"ktest.bin"
    ok &= good
    out.append("DISK-CHECK: /data/ktest.lnk %s" % ("symlink -> ktest.bin" if good else "MISSING or wrong"))
    # ハードリンク（ktest の F-12 が残す）：ktest.bin と同じ inode で、リンク数 2
    hl, kb = lookup("/ktest.hl"), lookup("/ktest.bin")
    good = bool(hl) and hl == kb and struct.unpack_from("<I", img, ins * 4096 + hl * 128 + 4)[0] == 2
    ok &= good
    out.append("DISK-CHECK: /data/ktest.hl %s" % ("hard link to ktest.bin (2 links)" if good else "MISSING or wrong"))
    # 使用中のブロックはビットマップで使用中、二重に使われていない。ビットマップで使用中なのに誰も使っていないブロック（漏れ）もない
    used = {}
    owner = {}
    stack = [1]
    seen = set()
    while stack:
        d = stack.pop()
        if d in seen:
            continue
        seen.add(d)
        bl, meta = blocks_of(d)
        for k, b in list(bl.items()) + [("index", b) for b in meta]:
            used[b] = used.get(b, 0) + 1
            owner.setdefault(b, (d, k, inode(d)[1]))
        if inode(d)[0] == 2:
            for _, ino in entries(d):
                stack.append(ino)
    # リンク数：ファイルとシンボリックリンクの inode の欄（0 は以前の版で 1）が、それを指す名前の数と同じ
    names = {}
    for d in seen:
        if inode(d)[0] == 2:
            for _, ino in entries(d):
                names[ino] = names.get(ino, 0) + 1
    badlinks = [(i, n) for i, n in names.items() if inode(i)[0] in (1, 3)
                and (struct.unpack_from("<I", img, ins * 4096 + i * 128 + 4)[0] or 1) != n]
    ok &= not badlinks
    out.append("DISK-CHECK: link counts %s" % ("match the directory entries" if not badlinks else "WRONG %r" % badlinks[:5]))
    bitmap = img[bms * 4096:(bms + bmn) * 4096]
    bad = [b for b in used if not (bitmap[b // 8] >> (b % 8)) & 1]
    dup = [b for b, c in used.items() if c > 1]
    lost = [b for b in range(data, nb) if (bitmap[b // 8] >> (b % 8)) & 1 and b not in used]
    ok &= not bad and not dup and not lost
    out.append("DISK-CHECK: %d files/directories, %d data blocks in use, %s" % (
        len(seen), len(used), "bitmap consistent, no leaked blocks" if not bad and not dup and not lost
        else "INCONSISTENT unmarked %r duplicated %r leaked %d %r" % (bad[:5], dup[:5], len(lost), lost[:5])))
    for b in (bad + dup)[:5]:
        out.append("DISK-CHECK: block %d: inode %d, file block %s, file size %d" % ((b,) + owner[b]))
    audit_ok = audit_check(entries, data_of, lookup, out)
    ok &= audit_ok
    out.append("DISK-CHECK: " + ("PASS" if ok else "FAIL"))
    return out


NGINX_MODE = False
HTTP_PORT = int(os.environ.get("KURA_HTTP_PORT", "18080"))
# 証明のエージェント（servers/attest、ゲストの 7700 番）へのホストの転送先（SR-07 の遠隔証明）
ATTEST_PORT = int(os.environ.get("KURA_ATTEST_PORT", "17700"))


# リンクの模擬ノード（link_sim）とQEMU の間の UDP のポート（QEMU の dgram ネットデバイス。1 データグラム = 1 Ethernet フレーム）
LINK_PORT = int(os.environ.get("KURA_LINK_PORT", "17210"))


# IOMMU（SR-03）：intel（VT-d、既定）か amd（AMD-Vi、test-iommu）
IOMMU = os.environ.get("KURA_IOMMU", "intel")


def kvm_available():
    return os.path.exists("/dev/kvm")


def intel_eim():
    """VT-d の拡張割込みモード（x2APIC の届け先）を装置に持たせるか。QEMU 8.2 は EIM に KVM の split irqchip を求め、
    TCG の CPU には x2APIC がないので、KVM のときだけ（GitHub Actions の結合テストは x2APIC・EIM で動く）"""
    return kvm_available()


def iommu_args():
    """IOMMU と、デバイスを置く PCIe のポート。VT-d では virtio-blk をルートポートの下（バス 1）、virtio-net をルートポート →
    スイッチの下（バス 4）に置く。QEMU 8.2 の amd-iommu はデバイスの DMA の送信元の番号を、デバイスを作った時点のバス番号
    （ブリッジの下はファームウェアが番号を振る前なので 0）で決めてしまい、ブリッジの下のデバイスを正しく区別できないため、
    AMD-Vi ではデバイスをすべてバス 0 に置く"""
    if IOMMU == "amd":
        return ["-device", "amd-iommu,intremap=on"]
    return ["-device", "intel-iommu,intremap=on,eim=" + ("on" if intel_eim() else "off"),
            "-device", "pcie-root-port,id=rp1,chassis=1,bus=pcie.0,addr=0x10",
            "-device", "pcie-root-port,id=rp2,chassis=2,bus=pcie.0,addr=0x11",
            "-device", "x3130-upstream,id=up0,bus=rp2",
            "-device", "xio3130-downstream,id=dn0,bus=up0,chassis=3,slot=0",
            "-device", "pcie-root-port,id=rp3,chassis=4,bus=pcie.0,addr=0x12"]


def dev_bus(which):
    """デバイスを置く場所（iommu_args を参照）"""
    if IOMMU == "amd":
        return {"blk": ",bus=pcie.0,addr=0x10", "net": ",bus=pcie.0,addr=0x11", "con": ",bus=pcie.0,addr=0x12"}[which]
    return {"blk": ",bus=rp1", "net": ",bus=dn0", "con": ",bus=rp3"}[which]


def apic_check(out):
    """x2APIC（SR-03）：Local APIC のモードと割込み再マップ表の形が、CPU・IOMMU の機能と合っているか。
    KVM では CPU に x2APIC があるので x2APIC モードになり、VT-d（eim=on）なら表は x2APIC の形（32 ビットの届け先）。
    QEMU 8.2 の TCG の CPU には x2APIC がないので xAPIC モード（表も xAPIC の形）"""
    x2 = "kura: local APIC: x2APIC mode" in out
    m = re.search(r"KTEST: IOMMU (\S+), local APIC (\S+), remapping entries in (\S+) ", out)
    ok = m is not None and (m.group(2) == "x2APIC") == x2
    if kvm_available():
        ok = ok and x2
    if m is not None and x2 and IOMMU == "intel" and intel_eim():
        ok = ok and m.group(3) == "x2APIC" and "x2APIC destinations (EIM)" in out
    if m is not None and (not x2 or IOMMU == "amd"):
        ok = ok and m.group(3) == "xAPIC"
    print("X2APIC-CHECK:", "PASS" if ok else "FAIL", ("%s, local APIC %s, remapping entries in %s format" % m.groups()) if m else "no IOMMU line from ktest")
    return ok


def net_args():
    """QEMU のユーザネットワーク（slirp、10.0.2.0/24）と virtio-net（modern のみ）。ホストの HTTP_PORT をゲストの 80 番へ転送する。
    NIC・slirp・リンクの模擬ノード（link_sim、UDP の dgram）を QEMU のハブ 0 につなぎ、同じリンクに置く（N-16：DAD と DHCPv6）。
    デバイスはバス 0 の外に置く（SR-03）：virtio-blk は PCIe のルートポートの下、virtio-net はルートポート → スイッチ（上流・下流ポート）の下"""
    return ["-netdev", "user,id=u0,hostfwd=tcp:127.0.0.1:%d-:80,hostfwd=tcp:127.0.0.1:%d-:7700" % (HTTP_PORT, ATTEST_PORT),
            "-netdev", "hubport,id=hu,hubid=0,netdev=u0",
            "-netdev", "dgram,id=sim0,local.type=inet,local.host=127.0.0.1,local.port=%d,remote.type=inet,remote.host=127.0.0.1,remote.port=%d"
            % (LINK_PORT + 1, LINK_PORT),
            "-netdev", "hubport,id=hs,hubid=0,netdev=sim0",
            "-netdev", "hubport,id=n0,hubid=0"] + iommu_args() + [
            "-drive", "file=%s,if=none,format=raw,id=d0" % DISK] + (
            # test-drivers：virtio の代わりに NVMe のコントローラと Intel 82574L（e1000e）。root task が代わりのドライバを動かす
            ["-device", "e1000e,netdev=n0" + dev_bus("net"), "-device", "nvme,drive=d0,serial=kura0" + dev_bus("blk")] if ALT_DRIVERS else
            ["-device", "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on" + dev_bus("net"),
             "-device", "virtio-blk-pci,drive=d0,disable-legacy=on,iommu_platform=on" + dev_bus("blk")]) + [
            # virtio-console（servers/vcon）：ホストの文字の端末。QEMU がホストの CON_PORT（start_echo_servers）につなぐ
            "-device", "virtio-serial-pci,disable-legacy=on,iommu_platform=on,max_ports=1" + dev_bus("con"),
            "-chardev", "socket,id=vc0,host=127.0.0.1,port=%d,reconnect=1" % CON_PORT,
            "-device", "virtconsole,chardev=vc0"]


ECHO_TCP, ECHO_UDP = 17007, 17008
# virtio-console の相手（CON-1）：ゲストが "KURA-CON-PING n" の行を書くと "KURA-CON-PONG n" を返す
CON_PORT = int(os.environ.get("KURA_CON_PORT", "17220"))
CON_STATS = {"pings": 0}
ALT_DRIVERS = False
# ゲストの NTP サーバ（servers/ntp）が問い合わせるホストの NTP サーバ（rootfs/etc/ntp.conf の 10.0.2.2:17123）
NTP_PORT = 17123
NTP_UNIX = 2208988800
QEMU_SPAN = (0.0, 0.0)
NTP_STATS = {"requests": 0, "forged": 0}
_echo_started = False


def ntp_reply(req, now, originate=None, stratum=2):
    """SNTP の応答（モード 4、版 4）。originate は問い合わせの transmit timestamp（偽の応答では別の値）"""
    import struct

    def ts(t):
        sec = int(t) + NTP_UNIX
        return struct.pack(">II", sec & 0xFFFFFFFF, int((t - int(t)) * (1 << 32)) & 0xFFFFFFFF)
    orig = req[40:48] if originate is None else originate
    return (bytes([0x24, stratum, 6, 0xEC]) + struct.pack(">II", 0, 0) + b"KURA" + ts(now) + orig + ts(now) + ts(now))


def ntp_loop():
    """問い合わせごとに、まず originate の違う偽の応答（2030 年）を送り、次に正しい応答（ホストの今の時刻）を送る"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", NTP_PORT))
    while True:
        d, a = s.recvfrom(512)
        if len(d) < 48 or d[0] & 7 != 3:
            continue
        NTP_STATS["requests"] += 1
        bogus = bytes(x ^ 0x5A for x in d[40:48])
        s.sendto(ntp_reply(d, 1893456000.0 + 86400 * 30, originate=bogus), a)
        NTP_STATS["forged"] += 1
        s.sendto(ntp_reply(d, time.time()), a)


# PR-09 の「必須のサービス」に入れないもの：アプリ（Linux 互換レイヤ・httpd）と試験用のサーバ（drv は T-05 の再起動の見本、drvdep は FR-21 の連鎖の再起動の見本、ktest）
NON_ESSENTIAL = ("linux", "httpd", "drv", "drvdep", "ktest")


def perf_report(out):
    """性能要件（PR-01・02・03・04・08・09・10）の測定値を要件と並べる。時間の判定は KVM のときだけ（TCG の値はエミュレーションの速さ）。メモリ使用量はいつも判定する。
    GitHub Actions の KVM は入れ子の仮想化なので、VM exit を伴う操作は実機より大きく出る"""
    kvm = os.path.exists("/dev/kvm")
    lines = []

    def num(pat):
        m = re.search(pat, out)
        return int(m.group(1)) if m else None

    def line(req, what, val, unit, limit, timing=True):
        if val is None:
            lines.append("PERF: %s %s: not measured" % (req, what))
            return
        verdict = ("meets" if val <= limit else "misses") if kvm or not timing else "TCG, reference only"
        lines.append("PERF: %s %s: %s %s (target %s %s or less; %s)" % (req, what, "{:,}".format(val), unit, "{:,}".format(limit), unit, verdict))

    line("PR-01", "IPC round trip, same core, 64-byte message", num(r"PR-01 IPC round trip.*64-byte message (\d+) cycles"), "cycles", 1000)
    line("PR-02", "system call round trip", num(r"PR-02 system call round trip: (\d+) cycles"), "cycles", 150)
    m = re.search(r"PR-03 context switch with an address-space switch: (\d+)\.(\d) ns", out)
    line("PR-03", "context switch with an address-space switch", int(m.group(1)) if m else None, "ns", 1000)
    a = num(r"boot loader started at (\d+) ms")
    b = num(r"PR-08 ktest started at (\d+) ms")
    line("PR-08", "boot time (boot loader start to ktest start)", b - a if a is not None and b is not None else None, "ms", 1000)
    # PR-04：割込みの遅延の p99.9（サイクルを TSC の周波数で µs に。ハードウェアが割込みを出してから CPU が受けるまでは含まない）
    mhz = num(r"TSC (\d+) MHz")
    m = re.search(r"PR-04 interrupt latency .*?: (\d+) interrupts, median (\d+) cycles, p99 (\d+), p99\.9 (\d+), max (\d+)", out)
    if m and mhz:
        n, p50, p99, p999, mx = (int(x) for x in m.groups())
        line("PR-04", "interrupt latency p99.9 over %d device interrupts (median %.1f, p99 %.1f, max %.1f us)" % (n, p50 / mhz, p99 / mhz, mx / mhz),
             round(p999 / mhz, 1), "us", 10)
    else:
        line("PR-04", "interrupt latency p99.9", None, "us", 10)
    # 参考：ドライバがそのコアで最も優先度が高く予算もあった割込みだけ（優先度の高いスレッド・予算切れを待った分を除く、カーネルの経路）
    m = re.search(r"PR-04 of which the driver was the highest priority on its core: (\d+) interrupts, median (\d+) cycles, p99 (\d+), p99\.9 (\d+), max (\d+)", out)
    if m and mhz:
        n, p50, p99, p999, mx = (int(x) for x in m.groups())
        line("PR-04", "(reference) the same when the driver was the highest priority on its core, p99.9 over %d interrupts (median %.1f, p99 %.1f, max %.1f us)" % (n, p50 / mhz, p99 / mhz, mx / mhz),
             round(p999 / mhz, 1), "us", 10)
    # PR-09：アイドル時のメモリ使用量（カーネルと必須のサービス）。全体の使用量から、アプリと試験用のサーバ
    # （root task が出すサーバごとの使用量）を引く
    m = re.search(r"PR-09 memory in use at ktest start: (\d+) KiB of (\d+) KiB RAM \(boot loader data incl\. kernel image and page tables (\d+) KiB, of which initrd (\d+) KiB\)", out)
    per = {k: int(v) for k, v in re.findall(r"root: memory used by (\w+): (\d+) KiB", out)}
    if m and per:
        used, ram, loader, initrd = (int(x) for x in m.groups())
        apps = sum(per.get(k, 0) for k in NON_ESSENTIAL)
        ess = sum(v for k, v in per.items() if k not in NON_ESSENTIAL)
        line("PR-09", "memory in use at idle by the kernel and the essential services (loader data incl. kernel and initrd %.1f MiB, essential services %.1f MiB, root task and shared memory %.1f MiB; the whole system with %s %.1f MiB, of %d MiB RAM)"
             % (loader / 1024, ess / 1024, (used - loader - apps - ess) / 1024, "/".join(NON_ESSENTIAL), used / 1024, ram // 1024),
             round((used - apps) / 1024, 1), "MiB", 64, timing=False)
    else:
        line("PR-09", "memory in use at idle", None, "MiB", 64, timing=False)
    # PR-10：スケーラビリティ（目標値は Linux との比較が要るので未設定）。ロックを取らない syscall と取る syscall の、コアを増やしたときの伸び
    for what, pat in (("time reads without the kernel lock", r"PR-10 time syscall \(no kernel lock\): 1 core (\d+)/s, (\d+) cores (\d+)/s"),
                      ("an empty stats read under the big kernel lock", r"PR-10 stats syscall \(big kernel lock\): 1 core (\d+)/s, (\d+) cores (\d+)/s")):
        m = re.search(pat, out)
        if m:
            one, n, many = int(m.group(1)), int(m.group(2)), int(m.group(3))
            lines.append("PERF: PR-10 %s: 1 core %s/s, %d cores %s/s (x%.2f, ideal x%d; reference only)" % (what, "{:,}".format(one), n, "{:,}".format(many), many / one if one else 0, n))
        else:
            lines.append("PERF: PR-10 %s: not measured" % what)
    m = re.search(r"PR-10 yield with nothing else to run \(no kernel lock\): (\d+) cores (\d+)/s; (\d+) of (\d+) calls without the lock", out)
    lines.append("PERF: PR-10 yield with nothing else to run: %s" % ("%s cores %s/s, %s of %s calls without the kernel lock" % (m.group(1), "{:,}".format(int(m.group(2))), m.group(3), m.group(4)) if m else "not measured"))
    lines.append("PERF: measured %s" % ("under KVM" if kvm else "under TCG emulation (no /dev/kvm): the values are not comparable with the targets"))
    return lines


def clock_check(out):
    """FR-26：RTC（古い日付）で起動したゲストの実時間が、NTP でホストの時刻に合わせ直されたか"""
    rtc = re.search(r"kura: wall clock: RTC (\d+)", out)
    m = re.search(r"KTEST: C-1 realtime (\d+) source (\d+)", out)
    lo, hi = QEMU_SPAN
    ok = (rtc is not None and m is not None and m.group(2) == "2" and lo - 5 <= int(m.group(1)) <= hi + 5
          and int(rtc.group(1)) < lo - 86400 and "KTEST: C-3 PASS" in out)
    print("CLOCK-CHECK:", "PASS" if ok else "FAIL", "RTC %s, guest wall clock %s, host %d..%d, %d NTP request(s), %d forged reply(ies) sent"
          % (rtc.group(1) if rtc else "?", m.group(1) if m else "?", lo, hi, NTP_STATS["requests"], NTP_STATS["forged"]))
    return ok


def start_echo_servers():
    """ゲストの試験（N-3・N-6）の相手：ホストの TCP と UDP のエコーサーバ（ゲストからは 10.0.2.2）"""
    global _echo_started
    if _echo_started:
        return
    _echo_started = True
    import socket
    import threading

    def tcp_conn(c):
        with c:
            while True:
                d = c.recv(65536)
                if not d:
                    return
                c.sendall(d)

    def tcp_loop():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", ECHO_TCP))
        s.listen(8)
        while True:
            c, _ = s.accept()
            threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()

    def udp_loop():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", ECHO_UDP))
        while True:
            d, a = s.recvfrom(65536)
            s.sendto(d, a)

    def con_conn(c):
        buf = b""
        with c:
            while True:
                d = c.recv(4096)
                if not d:
                    return
                buf += d
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.startswith(b"KURA-CON-PING "):
                        CON_STATS["pings"] += 1
                        c.sendall(b"KURA-CON-PONG " + line[14:] + b"\n")

    def con_loop():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", CON_PORT))
        s.listen(8)
        while True:
            c, _ = s.accept()
            threading.Thread(target=con_conn, args=(c,), daemon=True).start()

    for f in (tcp_loop, udp_loop, ntp_loop, link_sim, con_loop):
        threading.Thread(target=f, daemon=True).start()


# ---------------- リンクの模擬ノード（N-16：IPv6 の DAD と DHCPv6） ----------------
SIM_MAC = bytes.fromhex("525600000001")
SLIRP_MAC = bytes.fromhex("52550a000202")
SIM_LL = bytes.fromhex("fe80000000000000") + bytes([SIM_MAC[0] ^ 2]) + SIM_MAC[1:3] + b"\xff\xfe" + SIM_MAC[3:]
FEC0 = bytes.fromhex("fec0000000000000")
# DHCPv6 で最初に申し出て DAD で守るアドレスと、Decline の後に申し出るアドレス
DHCP6_DUP = FEC0 + bytes.fromhex("0000000000d00001")
DHCP6_GOOD = FEC0 + bytes.fromhex("0000000000d00002")
DNS6 = FEC0 + bytes.fromhex("0000000000000003")
SIM = {}


def link_sim_reset():
    SIM.clear()
    SIM.update({"guest": None, "dad": [], "defended": [], "msgs": [], "ra": 0, "declined": False, "renew": 0, "macs": {}})


def eui64(mac):
    return bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:]


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ip6_frame(dmac, src, dst, nh, payload, hop=255):
    ph = src + dst + struct.pack("!IxxxB", len(payload), nh)
    c = csum(ph + payload)
    off = 2 if nh == 58 else 6
    payload = payload[:off] + struct.pack("!H", c or 0xFFFF) + payload[off + 2:]
    return dmac + SIM_MAC + b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, len(payload), nh, hop) + src + dst + payload


def mc_mac(dst):
    return b"\x33\x33" + dst[12:]


def link_sim():
    """ゲストと同じリンクにいるノード（QEMU のハブ）：
    - ルータ広告（ルータの寿命 0、M・O フラグ）でゲストに DHCPv6 を使わせる
    - ゲストの DAD の近隣要請を記録し、ゲストの EUI-64 の SLAAC アドレスと DHCP6_DUP を近隣広告で守る（重複に見せる）
    - DHCPv6 のサーバ：最初は DHCP6_DUP を、Decline の後は DHCP6_GOOD を申し出る（T1 3 秒・T2 5 秒・推奨 8 秒・有効 12 秒）。DNS は fec0::3"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", LINK_PORT))
    peer = ("127.0.0.1", LINK_PORT + 1)
    link_sim_reset()
    s.settimeout(1.0)

    def send(f):
        try:
            s.sendto(f, peer)
        except OSError:
            pass

    def ra():
        body = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0xC0, 0, 0, 0) + bytes([1, 1]) + SIM_MAC
        SIM["ra"] += 1
        send(ip6_frame(mc_mac(b"\0" * 15 + b"\1"), SIM_LL, bytes.fromhex("ff020000000000000000000000000001"), 58, body))

    def na(target):
        body = struct.pack("!BBHI", 136, 0, 0, 0x20000000) + target + bytes([2, 1]) + SIM_MAC
        send(ip6_frame(mc_mac(b"\0" * 15 + b"\1"), SIM_LL, bytes.fromhex("ff020000000000000000000000000001"), 58, body))

    def dhcp(src_mac, src, msg):
        typ, xid = msg[0], msg[1:4]
        opts, q = {}, 4
        while q + 4 <= len(msg):
            code, ln = struct.unpack("!HH", msg[q:q + 4])
            opts.setdefault(code, msg[q + 4:q + 4 + ln])
            q += 4 + ln
        names = {1: "Solicit", 3: "Request", 5: "Renew", 6: "Rebind", 9: "Decline", 11: "Information-request"}
        SIM["msgs"].append(names.get(typ, str(typ)))
        if 1 not in opts:
            return
        opt = lambda c, d: struct.pack("!HH", c, len(d)) + d
        base = opt(1, opts[1]) + opt(2, b"\0\3\0\1" + SIM_MAC)
        if typ == 9:
            SIM["declined"] = True
            reply = 7, base + opt(13, b"\0\0")
        elif typ == 11:
            reply = 7, base + opt(23, DNS6)
        elif typ in (1, 3, 5, 6) and 3 in opts:
            iaid = opts[3][:4]
            addr = DHCP6_GOOD if SIM["declined"] else DHCP6_DUP
            if typ in (5, 6):
                SIM["renew"] += 1
            ia = iaid + struct.pack("!II", 3, 5) + opt(5, addr + struct.pack("!II", 8, 12))
            reply = (2 if typ == 1 else 7), base + opt(3, ia) + opt(23, DNS6)
        else:
            return
        body = struct.pack("!HHHH", 547, 546, 8 + 4 + len(reply[1]), 0) + bytes([reply[0]]) + xid + reply[1]
        send(ip6_frame(src_mac, SIM_LL, src, 17, body, hop=64))

    last_ra = 0.0
    while True:
        # ゲストを見つけてから 30 秒の間、2 秒ごとにルータ広告を送る（ルータ要請にはすぐ答える）
        if SIM["guest"] is not None and time.time() - last_ra > 2 and SIM["ra"] < 15:
            last_ra = time.time()
            ra()
        try:
            f, _ = s.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            return
        if len(f) < 54 or f[12:14] != b"\x86\xdd" or f[6:12] in (SIM_MAC, SLIRP_MAC):
            continue
        smac = f[6:12]
        # ゲストは最も多くのフレームを送った MAC とする（ほかの送り手のフレームが混じることがある：GitHub Actions の 1 コアの試験で見た）
        SIM["macs"][smac] = SIM["macs"].get(smac, 0) + 1
        SIM["guest"] = max(SIM["macs"], key=SIM["macs"].get)
        src, dst, nh, p = f[22:38], f[38:54], f[20], f[54:]
        if nh == 58 and len(p) >= 24 and p[0] == 135 and src == b"\0" * 16:
            target = p[8:24]
            SIM["dad"].append(target.hex())
            if target == FEC0 + eui64(smac) or target == DHCP6_DUP:
                SIM["defended"].append(target.hex())
                na(target)
        elif nh == 58 and len(p) >= 8 and p[0] == 133:
            last_ra = time.time()
            ra()
        elif nh == 17 and len(p) >= 12 and struct.unpack("!H", p[2:4])[0] == 547:
            dhcp(smac, src, p[8:])


def link_check():
    """N-16 のホスト側の確かめ：リンクローカル・SLAAC（守った EUI-64 と作り直したもの）・DHCPv6（守ったものと次のもの）の DAD の
    近隣要請を見て、Solicit・Request・Decline・Renew が来た"""
    g = SIM.get("guest")
    if g is None:
        return "LINK-CHECK: FAIL no frame from the guest reached the link"
    dad = SIM["dad"]
    ll = (bytes.fromhex("fe80000000000000") + eui64(g)).hex()
    slaac = [t for t in dad if t.startswith(FEC0.hex()) and t not in (DHCP6_DUP.hex(), DHCP6_GOOD.hex())]
    msgs = SIM["msgs"]
    conds = [("link-local DAD", ll in dad), ("EUI-64 SLAAC DAD", (FEC0 + eui64(g)).hex() in slaac),
             ("regenerated SLAAC DAD", len(set(slaac)) >= 2), ("DHCPv6 duplicate DAD", DHCP6_DUP.hex() in dad),
             ("DHCPv6 address DAD", DHCP6_GOOD.hex() in dad), ("Solicit", "Solicit" in msgs), ("Request", "Request" in msgs),
             ("Decline", "Decline" in msgs), ("Renew with IA_NA", SIM["renew"] >= 1)]
    missing = [n for n, c in conds if not c]
    return "LINK-CHECK: %s DAD probes for %d address(es) (%d defended), DHCPv6 messages: %s%s" % (
        "FAIL" if missing else "PASS", len(set(dad)), len(SIM["defended"]),
        ", ".join("%s x%d" % (m, msgs.count(m)) for m in dict.fromkeys(msgs)) or "none",
        "; missing: %s; guest %s, frames by MAC %s, probed %s" % (", ".join(missing), g.hex(), ", ".join("%s x%d" % (m.hex(), n) for m, n in SIM["macs"].items()), " ".join(dict.fromkeys(dad))) if missing else "")


def host_http_test(report):
    """ゲストの HTTP サーバ（tests/linux/httpd.c）に、QEMU のポート転送を通して要求を送って確かめる"""
    import http.client
    import threading
    fails = []

    def get(path):
        c = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=60)
        c.request("GET", path)
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, body

    try:
        index = open(os.path.join(KURA, "rootfs", "www", "index.html"), "rb").read()
        # サーバが待ち受けを始めるまで（nginx は起動の印を出さないので）数回やり直す
        for i in range(30):
            try:
                st, body = get("/index.html")
                break
            except (ConnectionError, OSError, http.client.HTTPException):
                if i == 29:
                    raise
                time.sleep(2)
        report("index.html: status %d, %d bytes, %s" % (st, len(body), "same" if body == index else "DIFFERENT"))
        if st != 200 or body != index:
            fails.append("index.html")
        t0 = time.time()
        st, body = get("/big.bin")
        dt = time.time() - t0
        ok = st == 200 and body == big_file()
        report("big.bin: status %d, %d bytes in %.2f s (%.0f KiB/s), %s" % (st, len(body), dt, len(body) / 1024 / max(dt, 1e-6), "same" if ok else "DIFFERENT"))
        if not ok:
            fails.append("big.bin")
        res = []

        def worker():
            try:
                res.append(get("/index.html"))
            except Exception as e:
                res.append((0, str(e).encode()))
        ts = [threading.Thread(target=worker) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        good = sum(1 for s2, b in res if s2 == 200 and b == index)
        report("4 concurrent requests: %d ok" % good)
        if good != 4:
            fails.append("concurrent")
        st, _ = get("/no-such-file")
        report("missing file: status %d" % st)
        if st != 404:
            fails.append("404")
        if NGINX_MODE:
            # nginx だけ：1 本の接続で続けて要求する（keep-alive）、範囲の要求（206）
            c = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=60)
            ka = []
            for _ in range(3):
                c.request("GET", "/index.html")
                r = c.getresponse()
                ka.append(r.status == 200 and r.read() == index)
            c.request("GET", "/big.bin", headers={"Range": "bytes=1000-1999"})
            r = c.getresponse()
            part = r.read()
            c.close()
            rng = r.status == 206 and part == big_file()[1000:2000]
            report("keep-alive: %d/3 ok on one connection, range request: status %d, %d bytes, %s" % (sum(ka), r.status, len(part), "same" if rng else "DIFFERENT"))
            if not all(ka) or not rng:
                fails.append("keep-alive/range")
        st, body = get("/quit")
        if st != 200:
            fails.append("quit")
    except Exception as e:
        fails.append("exception: %r" % e)
    report("PASS" if not fails else "FAIL " + ", ".join(fails))


MEMDUMP = None  # BUILD/memdump.bin（test のとき：ktest が K-4 まで進んだら QMP でゲストの物理メモリを全部書き出す）


def qmp_pmemsave(sock, path, size):
    """QMP でゲストの物理メモリ [0, size) をファイルに書き出す"""
    import json
    import socket as so
    c = so.socket(so.AF_UNIX, so.SOCK_STREAM)
    c.connect(sock)
    f = c.makefile("rw")
    f.readline()
    for cmd in ({"execute": "qmp_capabilities"}, {"execute": "pmemsave", "arguments": {"val": 0, "size": size, "filename": path}}):
        f.write(json.dumps(cmd) + "\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                break
    c.close()


def sign_check(out):
    """鍵管理サーバの Ed25519 の署名（KEYS-SIGN）を、ホストの cryptography で独立に検証する。機械の秘密から鍵を導いたなら、
    公開鍵が機械の秘密から計算したもの（HMAC-SHA256(機械の秘密, "kura signing key v1" + 鍵の番号)、ktest の badge 1）と一致するかも見る"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    m = re.search(r'KTEST: KEYS-SIGN pk ([0-9a-f]{64}) sig ([0-9a-f]{128}) msg "([^"]*)"', out)
    if m is None:
        print("SIGN-CHECK: FAIL no signature from ktest")
        return False
    pk, sig, msg = bytes.fromhex(m.group(1)), bytes.fromhex(m.group(2)), m.group(3).encode()
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        valid = True
    except InvalidSignature:
        valid = False
    derived = "signing keys and the storage key derived from the machine key" in out
    want = None
    if derived:
        seed = hmac.new(machine_key(), b"kura signing key v11", hashlib.sha256).digest()
        want = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ok = valid and (want is None or want == pk)
    print("SIGN-CHECK:", "PASS" if ok else "FAIL", "Ed25519 signature %s by the host; public key %s" % (
        "verified" if valid else "REJECTED",
        "matches the one derived from the machine key" if want == pk else ("does NOT match the machine key" if derived else "random (no machine key)")))
    return ok


def key_check(out):
    """SR-10：鍵用のメモリがあり（カーネルの自己検査・root の割当て・keys サーバ）、ゲストの物理メモリの中で機械の秘密が
    鍵用の領域（カーネルが表示した 2 MiB）の外に残っていないか（ブートローダ・ファームウェアのバッファ・Handoff のコピーを含む）"""
    m = re.search(r"kura: key memory: 2 MiB at (0x[0-9a-f]+)", out)
    lines_ok = (m is not None and "kura: key memory self-test OK" in out and "root: key memory: " in out
                and "keys: keys, the machine key and the stack are in key memory" in out and "SR-10 not met" not in out)
    if not lines_ok:
        print("KEY-CHECK: FAIL key memory is missing (kernel, root or keys server)")
        return False
    if MEMDUMP is None or not os.path.exists(MEMDUMP):
        print("KEY-CHECK: FAIL no memory dump")
        return False
    base = int(m.group(1), 16)
    mem = open(MEMDUMP, "rb").read()
    key = machine_key()
    hits = []
    i = mem.find(key)
    while i >= 0:
        hits.append(i)
        i = mem.find(key, i + 1)
    outside = [h for h in hits if not (base <= h < base + (1 << 21))]
    ok = len(hits) > 0 and not outside
    for h in outside[:4]:
        print("KEY-CHECK: copy at %#x: before %s after %s" % (h, mem[max(0, h - 48):h].hex(), mem[h + 32:h + 80].hex()))
    if ok:
        os.remove(MEMDUMP)
    print("KEY-CHECK:", "PASS" if ok else "FAIL", "machine key found %d time(s) in guest memory, %d outside key memory (%s)%s"
          % (len(hits), len(outside), m.group(1), "" if not outside else ": " + ", ".join(hex(h) for h in outside[:8])))
    return ok


OVMF_VARS = "/usr/share/OVMF/OVMF_VARS_4M.fd"


# Secure Boot 版の OVMF のコード（test-fw-update は版の文字列を変えた「更新後のファームウェア」に替える）
OVMF_CODE_SB = os.environ.get("KURA_OVMF_CODE", "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")

# 真なら OVMF の変数ストアを起動のたびに作り直さない（test-dbx：dbx の更新が次の起動に残ることを確かめる）
KEEP_VARS = False


def firmware_args(vars_fd, sb, enroll=True):
    """OVMF の引数。sb なら Secure Boot 版（SMM が要る）と、PK・KEK・db を登録した変数ストア。
    enroll が偽か、KEEP_VARS で変数ストアがあれば、そのまま使う"""
    if sb:
        if enroll and not (KEEP_VARS and os.path.exists(vars_fd)):
            secureboot.enroll(OVMF_VARS, vars_fd, secureboot.keys(SB_KEYS))
        return ["-global", "driver=cfi.pflash01,property=secure,value=on",
                "-drive", "if=pflash,format=raw,readonly=on,file=" + OVMF_CODE_SB,
                "-drive", "if=pflash,format=raw,file=" + vars_fd]
    shutil.copy(OVMF_VARS, vars_fd)
    return ["-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive", "if=pflash,format=raw,file=" + vars_fd]


def qemu(timeout=120, extra=(), mem="512", smp=None, until=None):
    vars_fd = os.path.join(BUILD, "OVMF_VARS.fd")
    sb = use_secureboot()
    machine = "q35,smm=on" if sb else "q35"
    cmd = ["qemu-system-x86_64", "-machine", machine, "-cpu", "max", "-m", mem, "-smp", smp or os.environ.get("KURA_SMP", "4"), "-nographic", "-no-reboot",
           ] + firmware_args(vars_fd, sb) + [
           "-drive", "format=raw,file=" + (ESP_IMAGE if ESP_IMAGE else "fat:rw:" + os.path.join(BUILD, "esp")),
           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-serial", "mon:stdio",
           # RTC はわざと古い日付にする：実時間はホストの NTP サーバ（start_echo_servers）で合わせ直されることを確かめる（FR-26）
           "-rtc", "base=" + os.environ.get("KURA_RTC", "2026-01-02T00:00:00")] + net_args() + list(extra)
    # 調査用：QEMU に足す引数（例：KURA_QEMU_EXTRA="-trace amdvi_page_fault"）
    cmd += os.environ.get("KURA_QEMU_EXTRA", "").split()
    tpm_args, tpm_proc = start_swtpm()
    cmd += tpm_args
    qmp_sock = os.path.join(BUILD, "qmp.sock")
    if MEMDUMP is not None:
        if os.path.exists(qmp_sock):
            os.remove(qmp_sock)
        cmd += ["-qmp", "unix:" + qmp_sock + ",server=on,wait=off"]
    dumped = False
    if kvm_available():
        # KVM では、割込みの再マップ（intel-iommu・amd-iommu の intremap、SR-03）は IOAPIC を QEMU 側に置く split でないと動かない
        cmd[cmd.index(machine)] = machine + ",kernel-irqchip=split"
        cmd[1:1] = ["-enable-kvm"]
    start_echo_servers()
    link_sim_reset()
    start = time.time()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    import threading
    def watchdog():
        if p.poll() is None:
            print("\nkura: QEMU timed out after %ds" % timeout, flush=True)
            p.kill()
    timer = threading.Timer(timeout, watchdog)
    timer.daemon = True
    timer.start()
    out = bytearray()
    host_lines = []
    started = False
    attested = False
    # 遠隔証明の参照値は起動するイメージから（起動の途中でブートローダが ESP を書き換える前に）
    ref = attest_reference() if use_tpm() else None

    def attest_report(ok, msg):
        line = "ATTEST-CHECK: %s %s" % ("PASS" if ok else "FAIL", msg)
        host_lines.append(line)
        print("\n" + line, flush=True)

    def report(msg):
        line = "HOST-HTTP: " + msg
        host_lines.append(line)
        print("\n" + line, flush=True)
    try:
        while True:
            b = p.stdout.read1(4096) if hasattr(p.stdout, "read1") else p.stdout.read(1)
            if not b:
                break
            out += b
            # until の行が出たら止める（参照機での計測など、起動の途中までで足りるとき）
            if until is not None and until in out and out.rfind(b"\n") > out.find(until):
                p.kill()
            # ネットワークの試験（I-1 で一度デバイスを壊し、N-7 で直す）が終わってから要求を送る
            if MEMDUMP is not None and not dumped and b"KTEST: KM-4" in out:
                dumped = True
                try:
                    qmp_pmemsave(qmp_sock, MEMDUMP, int(mem.rstrip("GM")) << (30 if mem.endswith("G") else 20))
                except Exception as ex:
                    print("\nkura: memory dump failed: %s" % ex, flush=True)
            if not started and (b"HTTPD: listening" in out or NGINX_MODE) and b"KTEST: N-7" in out:
                started = True
                import threading
                threading.Thread(target=host_http_test, args=(report,), daemon=True).start()
            if ref is not None and not attested and b"attest: listening" in out and b"KTEST: N-7" in out:
                attested = True
                import threading
                threading.Thread(target=attest_remote, args=(ref, attest_report), daemon=True).start()
            sys.stdout.write(b.decode("utf-8", "replace").replace("\x1b", ""))
            sys.stdout.flush()
    finally:
        p.wait()
        timer.cancel()
        if tpm_proc is not None:
            try:
                tpm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tpm_proc.kill()
    # isa-debug-exit：書いた値 v に対して終了コード (v << 1) | 1
    global QEMU_SPAN
    QEMU_SPAN = (start, time.time())
    return p.returncode, out.decode("utf-8", "replace") + "\n" + "\n".join(host_lines)


def attest_reference():
    """遠隔証明の参照値（tools/attest.py）：これから起動する ESP のカーネル・initrd・署名ファイル・ブートローダ"""
    import attest
    return attest.reference(fat_read(ESP_IMAGE) if ESP_IMAGE else os.path.join(BUILD, "esp"), authenticode)


def attest_remote(ref, report):
    """ホストの検証者として、ゲストの証明のエージェントに Quote・イベントログ・AK と EK の結び付きを問い合わせて確かめる"""
    import attest
    global ATTEST_NEGATIVE
    negative = ATTEST_NEGATIVE
    ATTEST_NEGATIVE = False
    try:
        ok = attest.verify("127.0.0.1", ATTEST_PORT, ref, report, secure_boot=use_secureboot(), negative=negative, ek_cas=ek_cas())
        report(ok, "remote attestation %s" % ("verified" if ok else "NOT verified"))
    except Exception as ex:
        report(False, "remote attestation failed: %r" % ex)


def attest_ok(out):
    """TPM を使う起動で、遠隔証明が全部通ったか"""
    return not use_tpm() or ("ATTEST-CHECK: PASS remote attestation verified" in out and "ATTEST-CHECK: FAIL" not in out and "KTEST: AT-4 PASS" in out
                             and (not use_ek_cert() or ("KTEST: AT-5 PASS" in out and "ATTEST-CHECK: PASS EK certificate chains" in out)))


def pcr9_check(out):
    """ゲストが読んだ PCR 9 を、ESP のカーネル・initrd・署名ファイルの SHA-256 から計算した値と比べる（計測ブート、SR-08）"""
    import re
    m = re.search(r"KTEST: TPM PCR9 ([0-9a-f]{64})", out)
    if not m:
        return ["TPM-CHECK: FAIL no PCR 9 value from the guest"]
    pcr = bytes.fromhex(expected_pcr9(os.path.join(BUILD, "esp")))
    if m.group(1) != pcr.hex():
        return ["TPM-CHECK: FAIL PCR 9 %s, expected %s" % (m.group(1), pcr.hex())]
    # PCR 4：ブートローダがイベントログから読んだ自分の計測値が、ホストで計算した Authenticode のハッシュと一致すること
    # （ブートローダの更新では、この値で新しいブートローダの PCR 4 を予測する）
    a = authenticode(open(os.path.join(BUILD, "esp", "EFI", "BOOT", "BOOTX64.EFI"), "rb").read()).hex()
    m4 = re.search(r"measured in PCR 4 as ([0-9a-f]{64}) \(event log replays PCR 4\)", out)
    if not m4 or m4.group(1) != a:
        return ["TPM-CHECK: FAIL boot loader measurement in PCR 4 %s, Authenticode %s" % (m4.group(1) if m4 else "(none)", a)]
    return ["TPM-CHECK: PASS PCR 9 = SHA-256 chain of kernel.elf, initrd.img, boot.sig (%s..); PCR 4 has the boot loader's Authenticode hash (%s..)" % (pcr.hex()[:16], a[:16])]


def patch_loader():
    """ブートローダの 1 バイト（起動時の表示の文字）を変える：別のブートローダを模す（PCR 4 が変わる）"""
    p = os.path.join(BUILD, "esp", "EFI", "BOOT", "BOOTX64.EFI")
    b = bytearray(open(p, "rb").read())
    i = b.find(b"Kura boot loader")
    assert i >= 0
    b[i + 15] = ord("R")
    # 別の（正しく署名された）ブートローダを模すので、署名し直す（Secure Boot で拒まれないように）
    open(p, "wb").write(sign_loader(bytes(b)))


def authenticode(pe):
    """PE の Authenticode のハッシュ（SHA-256）：ファームウェアが PCR 4 に記録する、起動したアプリの計測値"""
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, pe_off + 6)[0]
    optsz = struct.unpack_from("<H", pe, pe_off + 20)[0]
    opt = pe_off + 24
    assert struct.unpack_from("<H", pe, opt)[0] == 0x20B, "PE32+ expected"
    csum = opt + 64
    cert_dir = opt + 112 + 4 * 8
    hdrs = struct.unpack_from("<I", pe, opt + 60)[0]
    cert_size = struct.unpack_from("<I", pe, cert_dir + 4)[0]
    h = hashlib.sha256()
    h.update(pe[:csum])
    h.update(pe[csum + 4:cert_dir])
    h.update(pe[cert_dir + 8:hdrs])
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        size, ptr = struct.unpack_from("<II", pe, o + 16)
        if size:
            secs.append((ptr, size))
    done = hdrs
    for ptr, size in sorted(secs):
        h.update(pe[ptr:ptr + size])
        done += size
    if len(pe) > done + cert_size:
        h.update(pe[done:len(pe) - cert_size])
    return h.digest()


LOADER_UPDATE_MAGIC = struct.unpack("<Q", b"KURALDR1")[0]
VERSION_TSR = os.path.join(KURA, "boot", "src", "version.tsr")


def build_loader(version):
    """版 version のブートローダを作って中身を返す（boot/src/version.tsr を一時的に書き換え、元に戻して作り直す）"""
    orig = open(VERSION_TSR).read()
    import re
    try:
        open(VERSION_TSR, "w").write(re.sub(r"LOADER_VERSION: u64 = \d+", "LOADER_VERSION: u64 = %d" % version, orig))
        data = sign_loader(open(os.path.join(build_pkg("boot"), "kura_boot.efi"), "rb").read())
    finally:
        open(VERSION_TSR, "w").write(orig)
        build_pkg("boot")
    return data


# ---------------- 本物の FAT16 の ESP（ブートローダが ESP に書く試験用） ----------------
# QEMU の fat:rw:（ホストのディレクトリを見せる仮想 FAT）はゲストの書込みを確実には反映しないため、test-loader-update では
# 本物の FAT16 のディスクイメージ（MBR + 1 区画、64 MiB）を作り、起動の合間にホストで読み書きする。ESP の名前はすべて 8.3 形式
ESP_IMAGE = None
FAT_SECTORS = 64 * 2048
FAT_PART_LBA = 2048
FAT_SPC = 4
FAT_RESERVED = 4
FAT_ROOT_ENTRIES = 512


def _fat_geometry():
    part = FAT_SECTORS - FAT_PART_LBA
    root_secs = FAT_ROOT_ENTRIES * 32 // 512
    clusters = (part - FAT_RESERVED - root_secs) // FAT_SPC
    fatsz = ((clusters + 2) * 2 + 511) // 512
    data = FAT_RESERVED + 2 * fatsz + root_secs
    return part, fatsz, data, (part - data) // FAT_SPC


def _name83(n):
    base, _, ext = n.upper().partition(".")
    assert 0 < len(base) <= 8 and len(ext) <= 3, "not an 8.3 name: " + n
    return base.ljust(8).encode() + ext.ljust(3).encode()


def fat_build(files, path):
    """files：{"EFI/BOOT/BOOTX64.EFI": 中身, ...} から FAT16 のディスクイメージを作る"""
    part, fatsz, data, nclus = _fat_geometry()
    img = bytearray(FAT_SECTORS * 512)
    # MBR：区画 1（FAT16 LBA、0x0E）
    struct.pack_into("<B3sB3sII", img, 446, 0x80, b"\0\0\0", 0x0E, b"\0\0\0", FAT_PART_LBA, part)
    img[510:512] = b"\x55\xAA"
    base = FAT_PART_LBA * 512
    bpb = struct.pack("<3s8sHBHBHHBHHHII", b"\xEB\x3C\x90", b"KURA    ", 512, FAT_SPC, FAT_RESERVED, 2, FAT_ROOT_ENTRIES, 0, 0xF8, fatsz, 32, 64, FAT_PART_LBA, part)
    bpb += struct.pack("<BBBI11s8s", 0x80, 0, 0x29, 0x4B555241, b"KURA ESP   ", b"FAT16   ")
    img[base:base + len(bpb)] = bpb
    img[base + 510:base + 512] = b"\x55\xAA"
    fat = [0xFFF8, 0xFFFF]
    tree = {}
    for p, d in files.items():
        parts = p.strip("/").split("/")
        node = tree
        for q in parts[:-1]:
            node = node.setdefault(q.upper(), {})
        node[parts[-1].upper()] = d

    def alloc(nbytes):
        n = max(1, (nbytes + FAT_SPC * 512 - 1) // (FAT_SPC * 512))
        first = len(fat)
        assert first + n <= nclus + 2, "ESP image is full"
        fat.extend(list(range(first + 1, first + n)) + [0xFFFF])
        return first

    def put(c, blob):
        size = FAT_SPC * 512
        for i in range(0, len(blob), size):
            o = base + (data + (c - 2) * FAT_SPC) * 512
            img[o:o + len(blob[i:i + size])] = blob[i:i + size]
            c = fat[c]

    def entry(name, attr, clus, size):
        # 作成・アクセス・更新の日時は 2026-01-01 00:00（0 は FAT の日付として正しくなく、UEFI の SetInfo が拒む）
        d = ((2026 - 1980) << 9) | (1 << 5) | 1
        return name + bytes([attr]) + struct.pack("<BBHHHHHH", 0, 0, 0, d, d, 0, 0, d) + struct.pack("<HI", clus, size)

    def write_dir(node, me, parent):
        ents = []
        if me:
            ents.append(entry(b".          ", 0x10, me, 0))
            ents.append(entry(b"..         ", 0x10, parent, 0))
        for n, v in sorted(node.items()):
            if isinstance(v, dict):
                c = alloc((len(v) + 2) * 32)
                write_dir(v, c, me)
                ents.append(entry(_name83(n), 0x10, c, 0))
            else:
                c = alloc(len(v)) if v else 0
                if v:
                    put(c, v)
                ents.append(entry(_name83(n), 0x20, c, len(v)))
        blob = b"".join(ents)
        if me:
            put(me, blob)
        else:
            assert len(ents) <= FAT_ROOT_ENTRIES
            off = base + (FAT_RESERVED + 2 * fatsz) * 512
            img[off:off + len(blob)] = blob
    write_dir(tree, 0, 0)
    fb = struct.pack("<%dH" % len(fat), *fat)
    for k in range(2):
        off = base + (FAT_RESERVED + k * fatsz) * 512
        img[off:off + len(fb)] = fb
    open(path, "wb").write(img)


def fat_read(path):
    """FAT16 のディスクイメージの全ファイル：{"EFI/BOOT/BOOTX64.EFI": 中身}（名前は大文字）"""
    img = open(path, "rb").read()
    lba = struct.unpack_from("<I", img, 446 + 8)[0]
    base = lba * 512
    spc = img[base + 13]
    res, nf, nroot = struct.unpack_from("<HBH", img, base + 14)
    fatsz = struct.unpack_from("<H", img, base + 22)[0]
    fat_off = base + res * 512
    root_off = fat_off + nf * fatsz * 512
    data_off = root_off + nroot * 32

    def chain(c, size=None):
        out = bytearray()
        n = 0
        while 2 <= c < 0xFFF8 and n < 65536:
            o = data_off + (c - 2) * spc * 512
            out += img[o:o + spc * 512]
            c = struct.unpack_from("<H", img, fat_off + 2 * c)[0]
            n += 1
        return bytes(out if size is None else out[:size])

    files = {}

    def walk(blob, prefix):
        for i in range(0, len(blob), 32):
            e = blob[i:i + 32]
            if e[0] == 0:
                break
            if e[0] == 0xE5 or e[11] == 0x0F or e[11] & 0x08 or e[0:1] == b".":
                continue
            name = e[0:8].decode().rstrip()
            ext = e[8:11].decode().rstrip()
            full = prefix + name + ("." + ext if ext else "")
            clus = struct.unpack_from("<H", e, 26)[0]
            size = struct.unpack_from("<I", e, 28)[0]
            if e[11] & 0x10:
                walk(chain(clus), full + "/")
            else:
                files[full] = chain(clus, size) if size else b""
    walk(img[root_off:data_off], "")
    return files


def esp_files():
    """build/esp の全ファイル（ESP のイメージを作る元）"""
    root = os.path.join(BUILD, "esp")
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root).replace(os.sep, "/").upper()] = open(p, "rb").read()
    return out


def stage_loader_update(files, efi, version, corrupt=False):
    """ESP（files）の \\kura\\update\\ に新しいブートローダと、開発用の鍵で署名した申込み（loader.sig）を置く"""
    body = struct.pack("<QQ", LOADER_UPDATE_MAGIC, version) + hashlib.sha256(efi).digest() + authenticode(efi)
    sig = key().sign(body)
    if corrupt:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    files["KURA/UPDATE/BOOTX64.EFI"] = efi
    files["KURA/UPDATE/LOADER.SIG"] = body + sig
    return authenticode(efi)


FW_UPDATE_MAGIC = struct.unpack("<Q", b"KURAFWU1")[0]


def stage_fw_request(files, pcr0, pcr2, free=1, corrupt=False):
    """ESP（files）に、開発用の鍵で署名したファームウェアの更新の申込み（\\kura\\fwupd.sig）を置く。
    pcr0・pcr2 は今のファームウェアの PCR の値（ブートローダが KURA-BOOT: TPM: firmware PCR 0 .. と表示する）、free は外す PCR のマスク"""
    body = struct.pack("<QQ", FW_UPDATE_MAGIC, free) + pcr0 + pcr2
    sig = key().sign(body)
    if corrupt:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    files["KURA/FWUPD.SIG"] = body + sig


FW_REF_MAGIC = struct.unpack("<Q", b"KURAFWR1")[0]


def stage_fw_ref(files, svn, digests, signer=None):
    """ESP（files）に、ファームウェアのベンダの鍵で署名した新しいファームウェアの PCR 0 の参照値（\\kura\\fwref.sig）を置く。
    digests は PCR 0 のイベントの SHA-256（計測される順）。signer を渡せばその鍵で署名する（偽の参照値の試験）"""
    body = struct.pack("<QQQ", FW_REF_MAGIC, svn, len(digests)) + b"".join(digests)
    files["KURA/FWREF.SIG"] = body + (signer or fw_vendor_key()).sign(body)


def pcr0_events(out):
    """ブートローダが表示した今のファームウェアの PCR 0 のイベントの SHA-256（計測された順）"""
    m = re.findall(r"KURA-BOOT: TPM: firmware PCR 0 events:((?: [0-9a-f]{64})*) \((\d+)\)", out)
    if not m:
        return None
    ds = [bytes.fromhex(h) for h in m[-1][0].split()]
    return ds if len(ds) == int(m[-1][1]) else None


def fold_pcr(digests):
    """PCR（0 から始めて）に計測値を順に extend した値"""
    v = bytes(32)
    for d in digests:
        v = hashlib.sha256(v + d).digest()
    return v


def reference_measurement(fw):
    """ベンダの参照機の代わり：ファームウェア fw を、使い捨ての TPM と ESP で起動し、ブートローダが表示する PCR 0 のイベントの
    計測値と PCR 0 を得る（カーネルに移る前に止める。手元の TPM・ESP・ディスクは触らない）"""
    global OVMF_CODE_SB, TPM_DIR, ESP_IMAGE
    saved = (OVMF_CODE_SB, TPM_DIR, ESP_IMAGE)
    try:
        OVMF_CODE_SB = fw
        TPM_DIR = os.path.join(BUILD, "tpm-reference")
        new_tpm()
        ESP_IMAGE = os.path.join(BUILD, "esp-reference.img")
        fat_build(esp_files(), ESP_IMAGE)
        print("\nkura: reference measurement of %s (scratch TPM and ESP)" % fw)
        _, out = qemu(timeout=300, until=b"KURA-BOOT: TPM: firmware PCR 0 events:")
    finally:
        OVMF_CODE_SB, TPM_DIR, ESP_IMAGE = saved
    shutil.rmtree(os.path.join(BUILD, "tpm-reference"), ignore_errors=True)
    return pcr0_events(out), firmware_pcrs(out)[0]


def firmware_pcrs(out):
    """ブートローダが表示した今のファームウェアの PCR 0・2"""
    m = re.findall(r"KURA-BOOT: TPM: firmware PCR 0 ([0-9a-f]{64}), PCR 2 ([0-9a-f]{64})", out)
    return (bytes.fromhex(m[-1][0]), bytes.fromhex(m[-1][1])) if m else (None, None)


def updated_ovmf(src, out):
    """ファームウェアの更新を模した OVMF を作る：圧縮された FVMAIN_COMPACT（LZMA）を展開し、ファームウェアの版の文字列
    （EV_S_CRTM_VERSION として PCR 0 に計測される、"2024.02-..." の形の UTF-16）の最後の 1 文字を変えて圧縮し直す。
    PEI・DXE の FV（同じく PCR 0）の中身も変わるので、PCR 0 だけが変わり、PCR 2・4・7 は変わらない。版の文字列を返す"""
    import lzma
    d = bytearray(open(src, "rb").read())
    hlen = struct.unpack_from("<H", d, 48)[0]
    assert d[40:44] == b"_FVH", "not a firmware volume"
    ffs = hlen
    ext = struct.unpack_from("<H", d, 52)[0]
    if ext:
        # 拡張ヘッダ（EFI_FIRMWARE_VOLUME_EXT_HEADER：FvName 16、ExtHeaderSize 4）の後ろ
        ffs = ext + struct.unpack_from("<I", d, ext + 16)[0]
    ffs = (ffs + 7) & ~7
    sec = ffs + 24
    fsize = int.from_bytes(d[ffs + 20:ffs + 23], "little")
    ssize = int.from_bytes(d[sec:sec + 3], "little")
    assert d[sec + 3] == 0x02 and uuid_le(d[sec + 4:sec + 20]) == "ee4e5898-3914-4259-9d6e-dc7bd79403cf", "FVMAIN_COMPACT is not LZMA"
    off = struct.unpack_from("<H", d, sec + 20)[0]
    comp = bytes(d[sec + off:sec + ssize])
    raw = lzma.decompress(comp, format=lzma.FORMAT_ALONE)
    m = re.search(rb"(?:\d\x00){4}\.\x00(?:\d\x00){2}(?:[^\x00]\x00)*?\x00\x00", raw)
    assert m, "no firmware version string"
    ver = m.group(0)[:-2]
    last = ver[-2:].decode("utf-16le")
    nv = ver[:-2] + (str((int(last) + 1) % 10) if last.isdigit() else "X").encode("utf-16le")
    assert raw.count(ver) >= 1
    new = raw.replace(ver + b"\x00\x00", nv + b"\x00\x00")
    c = lzma.compress(new, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "lc": 3, "lp": 0, "pb": 2}])
    # EDK2 の LZMA の見出しは展開後の大きさを持つ（Python は「不明」を書く）
    c = c[:5] + struct.pack("<Q", len(new)) + c[13:]
    flen = struct.unpack_from("<Q", d, 32)[0]
    nss = off + len(c)
    nfs = 24 + nss
    assert ffs + nfs <= flen - 64, "the recompressed firmware does not fit"
    end = max(ffs + fsize, ffs + nfs)
    d[sec:sec + 3] = nss.to_bytes(3, "little")
    d[ffs + 20:ffs + 23] = nfs.to_bytes(3, "little")
    d[sec + off:sec + off + len(c)] = c
    d[ffs + nfs:end] = b"\xff" * (end - ffs - nfs)
    # FFS のヘッダの検査和（State と File の検査和を 0 として、ヘッダの和が 0）
    h = bytearray(d[ffs:ffs + 24])
    h[16] = h[17] = h[23] = 0
    d[ffs + 16] = (-sum(h)) & 0xFF
    open(out, "wb").write(bytes(d))
    return nv.decode("utf-16le")


def uuid_le(b):
    import uuid
    return str(uuid.UUID(bytes_le=bytes(b)))


OVMF_VARS_MS = os.environ.get("KURA_OVMF_VARS_MS", "/usr/share/OVMF/OVMF_VARS_4M.ms.fd")


def shim_image():
    """Microsoft の UEFI CA で署名された shim（Ubuntu の shim-signed）。KURA_SHIM、なければ apt-get download で取ってきて展開する"""
    p = os.environ.get("KURA_SHIM")
    if p:
        return open(p, "rb").read()
    d = os.path.join(BUILD, "shim")
    for f in ("shimx64.efi.dualsigned", "shimx64.efi.signed.latest", "shimx64.efi.signed"):
        q = os.path.join(d, "x", "usr", "lib", "shim", f)
        if os.path.exists(q):
            return open(q, "rb").read()
    os.makedirs(d, exist_ok=True)
    subprocess.run(["apt-get", "download", "shim-signed"], cwd=d, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deb = [f for f in os.listdir(d) if f.endswith(".deb")][0]
    subprocess.run(["dpkg-deb", "-x", os.path.join(d, deb), os.path.join(d, "x")], check=True)
    return shim_image()


def probe_vars(name, vars_from):
    p = os.path.join(BUILD, "sb", name + "-vars.fd")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if vars_from is not None:
        shutil.copy(vars_from, p)
    return p


def sb_probe(name, loader, stage=None, timeout=90, vars_from=None, until=None):
    """Secure Boot の OVMF で、build/esp のブートローダを loader に替えて起動し、ブートローダが動き出したか・拒まれたかが分かるまでの出力を返す
    （ネットワーク・TPM なし）。stage は ESP に足すファイル {相対パス: 中身}。vars_from があればその変数ストアの写しで起動する
    （鍵を登録し直さない）。until は止める合図の正規表現（ブートローダの出力）"""
    d = os.path.join(BUILD, "sb", name)
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(os.path.join(BUILD, "esp"), d)
    open(os.path.join(d, "EFI", "BOOT", "BOOTX64.EFI"), "wb").write(loader)
    for rel, data in (stage or {}).items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        open(os.path.join(d, rel), "wb").write(data)
    cmd = (["qemu-system-x86_64", "-machine", "q35,smm=on", "-cpu", "max", "-m", "512", "-nographic", "-no-reboot", "-net", "none"]
           + firmware_args(probe_vars(name, vars_from), True, enroll=vars_from is None)
           + ["-drive", "format=raw,file=fat:rw:" + d, "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-serial", "mon:stdio"])
    if os.path.exists("/dev/kvm"):
        cmd[1:1] = ["-enable-kvm"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    out = bytearray()
    end = time.time() + timeout
    import select
    while time.time() < end:
        r, _, _ = select.select([p.stdout], [], [], 1)
        if r:
            b = os.read(p.stdout.fileno(), 4096)
            if not b:
                break
            out += b
        # ファームウェアが拒んだ、またはブートローダが署名の検証（または更新の判断）まで進んだら止める
        if until is not None and re.search(until, out):
            break
        if b"Access Denied" in out or b"No bootable option" in out or until is None and b"signature OK (Ed25519)" in out and (stage is None or re.search(rb"boot loader update[^\n]*\n", out)):
            break
    p.kill()
    p.wait()
    text = out.decode("utf-8", "replace").replace("\x1b", "")
    lines = [l.strip() for l in text.splitlines() if "BdsDxe:" in l or "KURA-BOOT" in l]
    print("\n".join("  [%s] %s" % (name, l[l.find("BdsDxe:") if "BdsDxe:" in l else l.find("KURA-BOOT"):]) for l in lines), flush=True)
    return text


def main():
    global MEMDUMP, ALT_DRIVERS, IOMMU
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    if cmd == "key":
        # 開発用の署名の鍵（なければ作る）と、ブートローダに埋め込む公開鍵 boot/src/pubkey.tsr を用意するだけ
        key()
    elif cmd == "build":
        build()
    elif cmd == "run":
        build()
        # run はディスクを残す（前の起動で書いた /data が見える）
        if not os.path.exists(DISK):
            new_disk()
        qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "300")))
    elif cmd == "test":
        build()
        new_disk()
        MEMDUMP = os.path.join(BUILD, "memdump.bin")
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")))
        dc = disk_check()
        print("\n".join(dc))
        if use_tpm():
            dc += pcr9_check(out)
            print(dc[-1])
        ic = check_indirect(os.path.join(BUILD, "esp", "kura", "kernel.elf"))
        print(ic)
        cc = cet_check()
        print(cc)
        lc = link_check()
        print(lc)
        print("\n".join(perf_report(out)))
        ok = ("CET-CHECK: PASS" in cc and "LINK-CHECK: PASS" in lc and "KTEST: ALL PASSED" in out and "LINUX-TEST: done, 0 failure(s)" in out and "hello-linux exited with status 0" in out
              and "HOST-HTTP: PASS" in out and "DISK-CHECK: PASS" in dc and "KPTI: check OK" in out
              and "INDIRECT-CHECK: PASS" in ic and "kura: Spectre v2: retpoline" in out and "kura: PCID" in out
              and (not use_tpm() or "TPM-CHECK: PASS" in dc[-1]) and attest_ok(out) and ring_check(out, "httpd-linux") and udp_ring_check(out, "hello-linux") and msi_check(out)
              and apic_check(out) and key_check(out) and sign_check(out) and "AUDIT-CHECK: PASS" in dc and clock_check(out)
              and (not use_secureboot() or ("KURA-BOOT: UEFI Secure Boot: enabled" in out and "KTEST: SB-1 PASS" in out)))
        print("\nkura: integration test", "PASSED" if ok else "FAILED", "(qemu exit %d)" % rc)
        sys.exit(0 if ok else 1)
    elif cmd == "repro":
        # LR-11：同じソースを、別の場所・別の環境で 2 回ビルドし直し、手元のビルドと 3 つとも 1 バイトも違わないことを確かめる
        build()
        mine = os.path.join(BUILD, "esp")
        base = os.path.join(BUILD, "repro")
        ok = True
        for env, umask, sub in REPRO_ENVS:
            t0 = time.time()
            other = rebuild_elsewhere(os.path.join(base, sub), env, umask)
            same, lines = compare_images(mine, other)
            print("REPRO: rebuilt in .../%s (%s, umask %s) in %.0f s" % (sub, ", ".join("%s=%s" % kv for kv in env.items()), umask, time.time() - t0))
            print("\n".join(lines))
            ok = ok and same
        # 比べ方そのものの確認：1 バイト変えたカーネルは違うと判定されること
        bad = os.path.join(base, "tampered")
        shutil.rmtree(bad, ignore_errors=True)
        shutil.copytree(mine, bad)
        kb = bytearray(open(os.path.join(bad, "kura", "kernel.elf"), "rb").read())
        kb[len(kb) // 2] ^= 1
        open(os.path.join(bad, "kura", "kernel.elf"), "wb").write(bytes(kb))
        detected = not compare_images(mine, bad)[0]
        print("REPRO: a kernel with one byte changed is", "detected" if detected else "NOT DETECTED")
        print("REPRO: manifest of the image: build/SHA256SUMS (%d files), expected PCR 9 %s" % (len(image_manifest(mine)), expected_pcr9(mine)))
        ok = ok and detected
        if ok:
            shutil.rmtree(base, ignore_errors=True)
        print("\nkura: LR-11 (reproducible build)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "verify-image":
        # LR-11：配布された起動イメージ（ESP のディレクトリ）が、このソースからビルドしたものと同じか確かめる
        if len(sys.argv) < 3:
            sys.exit("usage: tools/kura.py verify-image <ESP directory>")
        theirs = os.path.abspath(sys.argv[2])
        other = rebuild_elsewhere(os.path.join(BUILD, "verify", "src", "kura"), {}, "022")
        same, lines = compare_images(other, theirs)
        print("\n".join(lines))
        print("REPRO: expected PCR 9 of the image built from this source:", expected_pcr9(other))
        print("\nkura: image", theirs, "IS" if same else "IS NOT", "reproduced from this source")
        sys.exit(0 if same else 1)
    elif cmd == "check-cap":
        r = check_cap()
        print(r)
        sys.exit(0 if "PASS" in r else 1)
    elif cmd == "check-indirect":
        elf = os.path.join(build_pkg("kernel"), "kura_kernel")
        r = check_indirect(elf)
        print(r)
        sys.exit(0 if "PASS" in r else 1)
    elif cmd == "test-numa":
        build()
        new_disk()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")), extra=NUMA_ARGS, mem="1G", smp="4")
        # ページの移動：Linux 互換レイヤのプロセスが別のノードのコアへ移るとページも移り、元のコアへ戻ると戻る
        ok = ("KTEST: ALL PASSED" in out and "2 NUMA node(s)" in out and "HOST-HTTP: PASS" in out and "per-core data placement OK" in out
              and "NUMA MISMATCH" not in out and "LINUX-TEST: done, 0 failure(s)" in out
              and "LINUX-TEST: NUMA: pages follow the process to a core on another node and back (sched_setaffinity, getcpu, move_pages) ok" in out
              and "for page migration" in out and re.search(r"linux: NUMA: pid \d+ moved from core \d+ \(node 1\) to core \d+ \(node 0\): [1-9]\d* pages migrated", out) is not None)
        print("\nkura: T-13 (NUMA, 4 cores / 2 nodes)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-persist":
        # 同じディスクで 2 回起動する：2 回目は既存の KuraFS をマウントし、1 回目に書いたファイルを読み返す（F-0）
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        rc1, out1 = qemu(timeout=t)
        rc2, out2 = qemu(timeout=t)
        dc = "\n".join(disk_check())
        ok = ("KTEST: ALL PASSED" in out1 and "formatted a new disk" in out1 and "KTEST: ALL PASSED" in out2
              and "formatted a new disk" not in out2 and "KTEST: F-0 PASS" in out2 and "DISK-CHECK: PASS" in dc
              and "AUDIT-CHECK: PASS" in dc and "boots 1,2," in dc and "KTEST: A-1 audit log boot 2," in out2)
        print(dc)
        print("\nkura: persistence across reboot", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-tamper":
        # 1 回目の起動で書いたファイルの暗号文をホストで 1 バイト変え、2 回目の起動でブロックサーバが検知して読ませないことを確かめる
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        rc1, out1 = qemu(timeout=t)
        l = tamper_disk("/ktest.bin")
        print("\nkura: flipped one bit of the ciphertext of logical block %d (first block of /data/ktest.bin)" % l)
        rc2, out2 = qemu(timeout=t)
        ok = ("KTEST: ALL PASSED" in out1 and "integrity check failed: data block was modified (block %d)" % l in out2
              and "KTEST: F-0 PASS" not in out2 and "KTEST: F-0 FAIL" in out2)
        print("\nkura: tamper detection", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-fuzz":
        # syscall・invocation・IPC と Linux 互換レイヤのファジング（NR-03）
        build(fuzz=True)
        new_disk()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "1200")))
        ok = "FUZZ: PASS" in out and "LFUZZ: done" in out and "PANIC" not in out.upper().replace("ON_PANIC", "")
        print("\nkura: fuzzing", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-tpm-seal":
        # SR-07：1 回目に ESP の鍵を TPM に封印する。2 回目は ESP に鍵がなくても /data を読める（鍵は TPM から）。
        # 3 回目はブートローダを 1 バイト変えて起動する：PCR 4 が違うので TPM は鍵を出さず、ESP に鍵があっても使わない
        if not use_tpm():
            sys.exit("kura: test-tpm-seal needs swtpm")
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        rc1, out1 = qemu(timeout=t)
        os.unlink(os.path.join(BUILD, "esp", "kura", "machine.key"))
        print("\nkura: removed \\kura\\machine.key from the ESP")
        rc2, out2 = qemu(timeout=t)
        open(os.path.join(BUILD, "esp", "kura", "machine.key"), "wb").write(machine_key())
        patch_loader()
        print("\nkura: put \\kura\\machine.key back and changed one byte of the boot loader")
        rc3, out3 = qemu(timeout=t)
        ok = ("machine key from \\kura\\machine.key sealed" in out1 and "KTEST: ALL PASSED" in out1
              and "machine key unsealed" in out2 and "KTEST: F-0 PASS" in out2 and "KTEST: ALL PASSED" in out2
              and "TPM refused to unseal the machine key" in out3 and "storage is unavailable" in out3
              and "KTEST: F-0 PASS" not in out3)
        print("\nkura: TPM key sealing", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-loader-update":
        # SR-07（運用）：ブートローダを更新しても /data を読めること。古いブートローダが署名済みの申込みを確かめ、
        # イベントログから新しいブートローダの PCR 4 を予測して鍵を封印し直し、入れ替える。新しいブートローダが初めて
        # 鍵を取り出したら前の封印を消すので、古いブートローダに戻されても鍵は出ない。ESP は本物の FAT16 のイメージ
        if not use_tpm():
            sys.exit("kura: test-loader-update needs swtpm")
        global ESP_IMAGE
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        ESP_IMAGE = os.path.join(BUILD, "esp.img")
        L = "EFI/BOOT/BOOTX64.EFI"
        files = esp_files()
        fat_build(files, ESP_IMAGE)
        rc1, out1 = qemu(timeout=t)
        v1 = files[L]
        v2 = build_loader(2)
        files = fat_read(ESP_IMAGE)
        a2 = stage_loader_update(files, v2, 2)
        fat_build(files, ESP_IMAGE)
        print("\nkura: staged boot loader version 2 (Authenticode %s.., version 1 is %s..)" % (a2.hex()[:16], authenticode(v1).hex()[:16]))
        rc2, out2 = qemu(timeout=t)
        files = fat_read(ESP_IMAGE)
        installed = files.get(L) == v2 and "KURA/UPDATE/LOADER.SIG" not in files and "KURA/UPDATE/BOOTX64.EFI" not in files
        print("kura: ESP after the update boot: boot loader is version 2: %s, update files removed: %s"
              % (files.get(L) == v2, "KURA/UPDATE/LOADER.SIG" not in files))
        files.pop("KURA/MACHINE.KEY", None)
        stage_loader_update(files, v1, 1)
        fat_build(files, ESP_IMAGE)
        print("kura: removed \\kura\\machine.key; staged a signed downgrade to version 1")
        rc3, out3 = qemu(timeout=t)
        files = fat_read(ESP_IMAGE)
        files[L] = v1
        stage_loader_update(files, v2, 3, corrupt=True)
        fat_build(files, ESP_IMAGE)
        print("kura: put boot loader version 1 back; staged an update with a broken signature")
        rc4, out4 = qemu(timeout=t)
        ESP_IMAGE = None
        ok1 = "sealed to PCR 0, 2, 4, 7, 8 in slot A" in out1 and "owner authorization set" in out1 and "KTEST: ALL PASSED" in out1
        ok2 = ("machine key resealed in slot B for the new boot loader" in out2 and "boot loader version 2 installed" in out2
               and "KTEST: ALL PASSED" in out2 and installed)
        ok3 = ("boot loader (written in Tsurugi), version 2" in out3 and "machine key unsealed from slot B" in out3
               and "measured in PCR 4 as " + a2.hex() in out3
               and "removed the previous seal of the machine key (slot A)" in out3
               and "update refused: not newer than the running boot loader" in out3
               and "KTEST: F-0 PASS" in out3 and "KTEST: ALL PASSED" in out3)
        ok4 = ("version 1" in out4 and "update refused: bad signature" in out4 and "TPM refused to unseal the machine key" in out4
               and "KTEST: F-0 PASS" not in out4)
        print("\nkura: provision %s / reseal+install %s / new loader unseals, old seal removed, downgrade refused %s / old loader refused, bad signature refused %s"
              % tuple("ok" if x else "NG" for x in (ok1, ok2, ok3, ok4)))
        ok = ok1 and ok2 and ok3 and ok4
        print("kura: boot loader update", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-dbx":
        # FR-01（運用）：Secure Boot の失効リスト（dbx）の更新。KEK で署名した更新（\\kura\\dbx.upd）をブートローダが
        # SetVariable で dbx に足す。dbx は PCR 7 に計測されるので、ブートローダはイベントログから新しい PCR 7 を予測して
        # 機械の秘密を封印し直してから書く。変数ストアは起動をまたいで残す（KEEP_VARS）。ESP は本物の FAT16 のイメージ
        if not use_tpm() or not use_secureboot():
            sys.exit("kura: test-dbx needs swtpm and the Secure Boot OVMF")
        global KEEP_VARS
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        KEEP_VARS = True
        vars_fd = os.path.join(BUILD, "OVMF_VARS.fd")
        if os.path.exists(vars_fd):
            os.remove(vars_fd)
        ESP_IMAGE = os.path.join(BUILD, "esp.img")
        L = "EFI/BOOT/BOOTX64.EFI"
        D = "KURA/DBX.UPD"
        files = esp_files()
        cur = files[L]
        # 失効させる別のブートローダ（正しく署名された、1 バイト違うもの）
        b = bytearray(cur)
        i = b.find(b"Kura boot loader")
        b[i + 15] = ord("R")
        old = sign_loader(secureboot.strip(bytes(b)))
        ka = authenticode(old)
        k = secureboot.keys(SB_KEYS)
        try:
            # 1. 失効させる前：別のブートローダもファームウェアに受け入れられる
            o0 = sb_probe("dbx-before", old)
            # 2. 初回の起動（鍵を封印）
            fat_build(files, ESP_IMAGE)
            rc1, out1 = qemu(timeout=t)
            # 3. KEK で署名した更新を置いて起動：封印し直して dbx に足す
            files = fat_read(ESP_IMAGE)
            files[D] = secureboot.dbx_auth([ka], *k["KEK"])
            fat_build(files, ESP_IMAGE)
            print("\nkura: staged a dbx update (signed by the KEK) revoking a signed boot loader (Authenticode %s..)" % ka.hex()[:16])
            rc2, out2 = qemu(timeout=t)
            files = fat_read(ESP_IMAGE)
            removed = D not in files
            # 4. 次の起動：新しい置き場から鍵が出て、前の置き場は消える。PCR 7 は新しい dbx
            files.pop("KURA/MACHINE.KEY", None)
            fat_build(files, ESP_IMAGE)
            rc3, out3 = qemu(timeout=t)
            # 5. 失効させたブートローダはファームウェアが拒む。今のブートローダは動く
            o1 = sb_probe("dbx-revoked", old, vars_from=vars_fd)
            o2 = sb_probe("dbx-current", cur, vars_from=vars_fd)
            # 6. 拒む更新：KEK でない鍵（db）の署名・自分を失効させる・すでに入っている
            until = rb"dbx update (refused|: all)[^\n]*\n|dbx updated[^\n]*\n"
            other = hashlib.sha256(b"kura: another revoked loader").digest()
            o3 = sb_probe("dbx-forged", cur, stage={"kura/dbx.upd": secureboot.dbx_auth([other], *k["db"])}, vars_from=vars_fd, until=until)
            o4 = sb_probe("dbx-self", cur, stage={"kura/dbx.upd": secureboot.dbx_auth([other, authenticode(cur)], *k["KEK"])}, vars_from=vars_fd, until=until)
            o5 = sb_probe("dbx-again", cur, stage={"kura/dbx.upd": secureboot.dbx_auth([ka], *k["KEK"])}, vars_from=vars_fd, until=until)
        finally:
            ESP_IMAGE = None
            KEEP_VARS = False
        ok0 = "KURA-BOOT" in o0 and "Access Denied" not in o0
        ok1 = "sealed to PCR 0, 2, 4, 7, 8 in slot A" in out1 and "KTEST: ALL PASSED" in out1 and attest_ok(out1)
        ok2 = ("machine key resealed in slot B for the new dbx" in out2 and "dbx updated: 1 boot loader hash(es) and 0 certificate(s) revoked" in out2
               and "KTEST: ALL PASSED" in out2 and attest_ok(out2) and removed)
        ok3 = ("machine key unsealed from slot B" in out3 and "removed the previous seal of the machine key (slot A)" in out3
               and "dbx update" not in out3 and "KTEST: F-0 PASS" in out3 and "KTEST: ALL PASSED" in out3 and attest_ok(out3))
        ok4 = "Access Denied" in o1 and "KURA-BOOT" not in o1 and "signature OK (Ed25519)" in o2
        ok5 = ("dbx update refused: the firmware rejected it: security violation" in o3 and "dbx update refused: it revokes" in o4
               and "1 entr(ies) are already in dbx; nothing to do" in o5)
        print("\nkura: other loader boots before %s / provision %s / reseal for PCR 7 + dbx updated %s / unseal from the new slot %s"
              " / revoked loader denied %s / forged, self-revoking, repeated updates refused %s" % tuple("ok" if x else "NG" for x in (ok0, ok1, ok2, ok3, ok4, ok5)))
        ok = ok0 and ok1 and ok2 and ok3 and ok4 and ok5
        print("kura: dbx update", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-sb-rotate":
        # FR-01（運用）：Secure Boot の鍵の入れ替え。新しい KEK（PK の署名で \\kura\\KEK.upd）、新しい db の鍵（新しい KEK の署名で
        # \\kura\\db.upd）、新しい db の鍵で署名したブートローダへの更新（秘密鍵を持たない外部の署名器で署名）、古い db の証明書の失効
        # （\\kura\\dbx.upd）を、起動ごとに 1 つずつ行う。どれも PCR 7 を変えるので、ブートローダが予測して機械の秘密を封印し直す
        # （ブートローダの更新は PCR 4 と、検証する db の証明書の記録（EV_EFI_VARIABLE_AUTHORITY）で変わる PCR 7 の両方）
        if not use_tpm() or not use_secureboot():
            sys.exit("kura: test-sb-rotate needs swtpm and the Secure Boot OVMF")
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        KEEP_VARS = True
        vars_fd = os.path.join(BUILD, "OVMF_VARS.fd")
        if os.path.exists(vars_fd):
            os.remove(vars_fd)
        ESP_IMAGE = os.path.join(BUILD, "esp.img")
        L = "EFI/BOOT/BOOTX64.EFI"
        k = secureboot.keys(SB_KEYS)
        kd = os.path.join(BUILD, "sb-rotate-keys")
        shutil.rmtree(kd, ignore_errors=True)
        pk2 = secureboot.new_key(kd, "PK2", "Kura Secure Boot PK (rotated)")
        kek2 = secureboot.new_key(kd, "KEK2", "Kura Secure Boot KEK (rotated)")
        db2 = secureboot.new_key(kd, "db2", "Kura Secure Boot db (rotated)")
        # 新しい db の鍵の署名は外部の署名器（ここでは openssl。本番では HSM）で行い、Python には秘密鍵を読ませない
        signer = "openssl dgst -sha256 -sign " + os.path.join(kd, "db2.key")
        outs = []
        try:
            files = esp_files()
            v1 = files[L]
            fat_build(files, ESP_IMAGE)
            outs.append(qemu(timeout=t)[1])
            # KEK は置き換える（古い KEK を外す。追記でない書込みなので、登録時（2026-01-01）より新しい時刻）
            # PK（プラットフォームの所有者の鍵）を置き換え、以後の KEK の変更は新しい PK で署名する
            steps = [("KURA/PK.SET", secureboot.pk_set_auth(pk2[1], *k["PK"], when=datetime.datetime(2026, 6, 15)),
                      "a PK replacement with a new PK (signed by the old PK)"),
                     ("KURA/KEK.SET", secureboot.kek_set_auth([kek2[1]], *pk2, when=datetime.datetime(2026, 7, 1)),
                      "a KEK replacement with a new KEK (signed by the new PK)"),
                     ("KURA/DB.UPD", secureboot.db_auth([db2[1]], *kek2), "a new db certificate (signed by the new KEK)")]
            for name, data, what in steps:
                files = fat_read(ESP_IMAGE)
                files[name] = data
                fat_build(files, ESP_IMAGE)
                print("\nkura: staged %s" % what)
                outs.append(qemu(timeout=t)[1])
            # 新しい db の鍵で署名したブートローダ（版 2）
            os.environ["KURA_SB_SIGN_CMD"] = signer
            os.environ["KURA_SB_SIGN_CERT"] = os.path.join(kd, "db2.crt")
            try:
                v2 = build_loader(2)
            finally:
                os.environ.pop("KURA_SB_SIGN_CMD")
                os.environ.pop("KURA_SB_SIGN_CERT")
            files = fat_read(ESP_IMAGE)
            files.pop("KURA/DB.UPD", None)
            a2 = stage_loader_update(files, v2, 2)
            fat_build(files, ESP_IMAGE)
            print("\nkura: staged boot loader version 2 signed by the new db key through an external signer (%s..)" % a2.hex()[:16])
            outs.append(qemu(timeout=t)[1])
            files = fat_read(ESP_IMAGE)
            installed = files.get(L) == v2
            # 古い db の証明書を失効させる（それで署名したブートローダはすべて拒まれる）
            files["KURA/DBX.UPD"] = secureboot.dbx_auth([], *kek2, certs=[k["db"][1]])
            fat_build(files, ESP_IMAGE)
            print("\nkura: staged a dbx update revoking the old db certificate (signed by the new KEK)")
            outs.append(qemu(timeout=t)[1])
            files = fat_read(ESP_IMAGE)
            files.pop("KURA/MACHINE.KEY", None)
            fat_build(files, ESP_IMAGE)
            outs.append(qemu(timeout=t)[1])
            # 確かめ：古い鍵のブートローダは拒まれ、新しいものは動く。拒む更新
            until = rb"(PK|KEK|db|dbx) update (refused|: all)[^\n]*\n|(PK|KEK|db|dbx) updated[^\n]*\n"
            o1 = sb_probe("rot-old", v1, vars_from=vars_fd)
            o2 = sb_probe("rot-new", v2, vars_from=vars_fd)
            other = hashlib.sha256(b"kura: rotate").digest()
            o3 = sb_probe("rot-db-forged", v2, stage={"kura/db.upd": secureboot.db_auth([], *db2, digests=[other])}, vars_from=vars_fd, until=until)
            o4 = sb_probe("rot-kek-forged", v2, stage={"kura/KEK.upd": secureboot.kek_auth([db2[1]], *kek2)}, vars_from=vars_fd, until=until)
            o5 = sb_probe("rot-dbx-self", v2, stage={"kura/dbx.upd": secureboot.dbx_auth([], *kek2, certs=[db2[1]])}, vars_from=vars_fd, until=until)
            o6 = sb_probe("rot-old-kek", v2, stage={"kura/db.upd": secureboot.db_auth([], *k["KEK"], digests=[other])}, vars_from=vars_fd, until=until)
            o8 = sb_probe("rot-kek-append", v2, stage={"kura/KEK.upd": secureboot.kek_auth([k["KEK"][1]], *pk2)}, vars_from=vars_fd, until=until)
            # 古い PK はもう効かない：古い PK で署名した KEK の追記・PK の置き換えはファームウェアが拒む。PK に 2 つの証明書はブートローダが断る
            o9 = sb_probe("rot-old-pk-kek", v2, stage={"kura/KEK.upd": secureboot.kek_auth([db2[1]], *k["PK"])}, vars_from=vars_fd, until=until)
            o10 = sb_probe("rot-old-pk-pk", v2, stage={"kura/PK.set": secureboot.pk_set_auth(k["PK"][1], *k["PK"], when=datetime.datetime(2026, 8, 1))},
                           vars_from=vars_fd, until=until)
            two = secureboot.auth_var(secureboot.esl(k["PK"][1]) + secureboot.esl(pk2[1]), pk2[0], pk2[1], "PK", secureboot.EFI_GLOBAL,
                                      datetime.datetime(2026, 8, 1), secureboot.NV | secureboot.BS | secureboot.RT | secureboot.TIME_AUTH)
            o11 = sb_probe("rot-pk-two", v2, stage={"kura/PK.set": two}, vars_from=vars_fd, until=until)
            # 古い db の鍵で署名した版 3 への更新は、ブートローダが断る（ファームウェアに拒まれて起動できなくなるため）
            v3 = secureboot.sign(secureboot.strip(v2), k["db"][0], k["db"][1], authenticode)
            st = {}
            stage_loader_update(st, v3, 3)
            o7 = sb_probe("rot-update-old-key", v2, stage={"kura/update/loader.sig": st["KURA/UPDATE/LOADER.SIG"], "kura/update/BOOTX64.EFI": v3},
                          vars_from=vars_fd)
        finally:
            ESP_IMAGE = None
            KEEP_VARS = False
        out1, out1b, out2, out3, out4, out5, out6 = outs
        ok1 = "sealed to PCR 0, 2, 4, 7, 8 in slot A" in out1 and "KTEST: ALL PASSED" in out1
        okpk = ("PK updated: replaced by 1 certificate(s) (signed by the PK" in out1b and "for the new PK (predicted PCR 7" in out1b
                and "KTEST: ALL PASSED" in out1b)
        ok2 = ("machine key unsealed from slot B" in out2 and "KEK updated: replaced by 1 certificate(s) (signed by the PK" in out2
               and "for the new KEK (predicted PCR 7" in out2 and "KTEST: ALL PASSED" in out2)
        ok3 = ("machine key unsealed from slot" in out3 and "db updated: 1 certificate(s) and 0 hash(es) added (signed by a KEK" in out3
               and "for the new db (predicted PCR 7" in out3 and "KTEST: ALL PASSED" in out3)
        ok4 = ("signed by another db certificate; PCR 7 will change" in out4 and "for the new boot loader (predicted PCR 4" in out4
               and ", PCR 7 " in out4 and "boot loader version 2 installed" in out4 and installed and "KTEST: ALL PASSED" in out4)
        ok5 = ("version 2" in out5 and "machine key unsealed from slot" in out5 and "TPM refused" not in out5
               and "dbx updated: 0 boot loader hash(es) and 1 certificate(s) revoked" in out5 and "KTEST: ALL PASSED" in out5 and attest_ok(out5))
        ok6 = ("machine key unsealed from slot" in out6 and "TPM refused" not in out6 and "KTEST: F-0 PASS" in out6
               and "KTEST: ALL PASSED" in out6 and attest_ok(out6))
        ok7 = "Access Denied" in o1 and "KURA-BOOT" not in o1 and "signature OK (Ed25519)" in o2
        ok8 = ("db update refused: the firmware rejected it: security violation" in o3
               and "KEK update refused: the firmware rejected it: security violation" in o4
               and "dbx update refused: it revokes the certificate that signs" in o5
               and "db update refused: the firmware rejected it: security violation" in o6
               and "KEK updated: 1 certificate(s) and 0 hash(es) added (signed by the PK" in o8
               and "boot loader update refused: the certificate that signs the new boot loader is revoked in dbx" in o7
               and "KEK update refused: the firmware rejected it: security violation" in o9
               and "PK update refused: the firmware rejected it: security violation" in o10
               and "PK update refused: the PK must be exactly one X.509 certificate" in o11)
        print("\nkura: provision %s / new PK %s / new KEK %s / new db certificate %s / loader signed by the new key (PCR 4+7 predicted) %s"
              " / old db certificate revoked %s / unseal after rotation %s / old-key loader denied %s / bad updates refused %s"
              % tuple("ok" if x else "NG" for x in (ok1, okpk, ok2, ok3, ok4, ok5, ok6, ok7, ok8)))
        ok = ok1 and okpk and ok2 and ok3 and ok4 and ok5 and ok6 and ok7 and ok8
        print("kura: Secure Boot key rotation", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-fw-update":
        # SR-07（運用）：ファームウェアを更新しても /data を読めること。封印した鍵は PCR 0（ファームウェア）に結び付いているため、
        # 署名した申込み（\\kura\\fwupd.sig）でブートローダが「次の 1 回の起動だけ PCR 0 を見ない」封印を作り（TPM の resetCount の
        # PolicyCounterTimer）、新しいファームウェアで初めて起動したブートローダがその PCR で封印し直す。ファームウェアの更新は、
        # OVMF の版の文字列を変えて圧縮し直したもので模す。ESP は本物の FAT16 のイメージ
        if not use_tpm() or not use_secureboot():
            sys.exit("kura: test-fw-update needs swtpm and the Secure Boot OVMF")
        global OVMF_CODE_SB
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        old_fw = OVMF_CODE_SB
        new_fw = os.path.join(BUILD, "OVMF_CODE_updated.fd")
        ver = updated_ovmf(old_fw, new_fw)
        ESP_IMAGE = os.path.join(BUILD, "esp.img")
        R = "KURA/FWUPD.SIG"
        files = esp_files()
        try:
            # 1. 初回の起動（鍵を置き場 A に封印）
            fat_build(files, ESP_IMAGE)
            rc1, out1 = qemu(timeout=t)
            p0, p2 = firmware_pcrs(out1)
            assert p0 is not None, "no firmware PCRs from the boot loader"
            # 2. 申込みを置いて、更新前のファームウェアで起動：窓を開く（置き場 B、PCR 0 なし、次の起動だけ）
            files = fat_read(ESP_IMAGE)
            files.pop("KURA/MACHINE.KEY", None)
            stage_fw_request(files, p0, p2)
            fat_build(files, ESP_IMAGE)
            print("\nkura: staged a firmware update request for PCR 0 %s.." % p0.hex()[:16])
            rc2, out2 = qemu(timeout=t)
            files = fat_read(ESP_IMAGE)
            removed = R not in files
            # 3. ファームウェアを更新して起動：窓の封印から鍵が出て、新しい PCR 0 で封印し直す（署名の壊れた申込みは拒む）
            OVMF_CODE_SB = new_fw
            print("kura: firmware updated to version %s (%s)" % (ver, new_fw))
            stage_fw_request(files, p0, p2, corrupt=True)
            fat_build(files, ESP_IMAGE)
            rc3, out3 = qemu(timeout=t)
            q0, q2 = firmware_pcrs(out3)
            # 4. 新しいファームウェアでもう一度：通常のポリシーで鍵が出る。古いファームウェアの申込みの使い回しは拒む
            files = fat_read(ESP_IMAGE)
            stage_fw_request(files, p0, p2)
            fat_build(files, ESP_IMAGE)
            print("\nkura: staged the old firmware's request again")
            rc4, out4 = qemu(timeout=t)
            # 5. 新しいファームウェアの申込みで窓を開き、6. 鍵を使わない起動（ブートローダが署名の検証で止まる）を挟むと、
            # 7. 窓は TPM が閉じる：ファームウェアを戻しても（PCR 0 以外は同じでも）鍵は出ない
            files = fat_read(ESP_IMAGE)
            stage_fw_request(files, q0, q2)
            fat_build(files, ESP_IMAGE)
            rc5, out5 = qemu(timeout=t)
            files = fat_read(ESP_IMAGE)
            good_sig = files["KURA/BOOT.SIG"]
            bad = dict(files)
            bad["KURA/BOOT.SIG"] = bytes([good_sig[0] ^ 1]) + good_sig[1:]
            fat_build(bad, ESP_IMAGE)
            print("\nkura: boot that does not reach the TPM (corrupted boot.sig)")
            rc6, out6 = qemu(timeout=120)
            fat_build(files, ESP_IMAGE)
            OVMF_CODE_SB = old_fw
            print("\nkura: firmware back to the old version; the window of step 5 has expired")
            rc7, out7 = qemu(timeout=t)
        finally:
            ESP_IMAGE = None
            OVMF_CODE_SB = old_fw
        ok1 = "sealed to PCR 0, 2, 4, 7, 8 in slot A" in out1 and "KTEST: ALL PASSED" in out1
        ok2 = ("firmware update request: signature OK" in out2 and "firmware update window opened: machine key sealed in slot B without PCR 0 for the next boot only" in out2
               and "KTEST: ALL PASSED" in out2 and removed)
        ok3 = ("TPM: firmware PCR 0 " + p0.hex() not in out3 and q0 is not None and q2 == p2
               and "machine key unsealed from slot B with the firmware update window (PCR 0 not checked" in out3
               and "machine key resealed in slot A for the new firmware" in out3 and "removed the previous seal of the machine key (slot B)" in out3
               and "firmware update request refused: bad signature" in out3
               and "KTEST: F-0 PASS" in out3 and "KTEST: ALL PASSED" in out3 and attest_ok(out3))
        ok4 = ("machine key unsealed from slot A (PCR 0, 2, 4, 7, 8 match)" in out4 and "firmware update request refused: it is for another firmware" in out4
               and "KTEST: F-0 PASS" in out4 and "KTEST: ALL PASSED" in out4)
        ok5 = "firmware update window opened: machine key sealed in slot B" in out5 and "KTEST: ALL PASSED" in out5
        ok6 = "KURA-BOOT: REFUSED" in out6 and "machine key" not in out6
        ok7 = "TPM refused to unseal the machine key" in out7 and "KTEST: F-0 PASS" not in out7
        print("\nkura: provision %s / window opened %s / new firmware unseals from the window and reseals %s / stale request refused %s"
              " / window reopened %s / boot without the TPM %s / expired window refused %s" % tuple("ok" if x else "NG" for x in (ok1, ok2, ok3, ok4, ok5, ok6, ok7)))
        ok = ok1 and ok2 and ok3 and ok4 and ok5 and ok6 and ok7
        print("kura: firmware update", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-fw-ref":
        # SR-07（運用）：ベンダが署名した参照値（\\kura\\fwref.sig、新しいファームウェアの PCR 0 のイベントの計測値の並び）から
        # ブートローダが新しい PCR 0 を予測し、窓を開かずにその値で封印し直す。ベンダの代わりに、更新後のファームウェアを
        # 参照機（使い捨ての TPM）で起動して計測値を得る。偽の参照値・古い版（SVN）の参照値は拒み、ファームウェアを戻すと鍵は出ない
        if not use_tpm() or not use_secureboot():
            sys.exit("kura: test-fw-ref needs swtpm and the Secure Boot OVMF")
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        old_fw = OVMF_CODE_SB
        new_fw = os.path.join(BUILD, "OVMF_CODE_updated.fd")
        ver = updated_ovmf(old_fw, new_fw)
        refs, ref_p0 = reference_measurement(new_fw)
        ok0 = refs is not None and ref_p0 is not None and fold_pcr(refs) == ref_p0
        print("kura: reference values of firmware %s: %s PCR 0 event(s), PCR 0 %s.. (%s)"
              % (ver, len(refs) if refs else 0, ref_p0.hex()[:16] if ref_p0 else "?", "the events reproduce PCR 0" if ok0 else "MISMATCH"))
        if not ok0:
            sys.exit("kura: firmware reference values FAILED (no reference measurement)")
        ESP_IMAGE = os.path.join(BUILD, "esp.img")
        R = "KURA/FWREF.SIG"
        try:
            # 1. 初回の起動（鍵を置き場 A に封印）。開発用の鍵（ベンダの鍵ではない）で署名した偽の参照値は拒む
            files = esp_files()
            stage_fw_ref(files, 2, refs, signer=key())
            fat_build(files, ESP_IMAGE)
            rc1, out1 = qemu(timeout=t)
            old_refs = pcr0_events(out1)
            p0, p2 = firmware_pcrs(out1)
            files = fat_read(ESP_IMAGE)
            removed1 = R not in files
            # 2. ベンダの参照値（SVN 2）を置いて、更新前のファームウェアで起動：予測した PCR 0 で置き場 B に封印する
            files.pop("KURA/MACHINE.KEY", None)
            stage_fw_ref(files, 2, refs)
            fat_build(files, ESP_IMAGE)
            print("\nkura: staged the vendor's reference values for firmware %s" % ver)
            rc2, out2 = qemu(timeout=t)
            files = fat_read(ESP_IMAGE)
            removed2 = R not in files
            # 3. ファームウェアを更新して起動：置き場 B から通常のポリシーで鍵が出る（窓はない）。古いファームウェアへの参照値（SVN 1）は拒む
            OVMF_CODE_SB = new_fw
            print("kura: firmware updated to version %s (%s)" % (ver, new_fw))
            stage_fw_ref(files, 1, old_refs or [bytes(32)])
            fat_build(files, ESP_IMAGE)
            rc3, out3 = qemu(timeout=t)
            q0, q2 = firmware_pcrs(out3)
            # 4. ファームウェアを戻す：どちらの置き場の PCR 0 にも合わないので鍵は出ない
            OVMF_CODE_SB = old_fw
            print("\nkura: firmware rolled back to the old version")
            rc4, out4 = qemu(timeout=t)
        finally:
            ESP_IMAGE = None
            OVMF_CODE_SB = old_fw
        ok1 = ("sealed to PCR 0, 2, 4, 7, 8 in slot A" in out1 and "firmware reference values refused: bad signature (not signed by the firmware vendor's key)" in out1
               and removed1 and old_refs is not None and p0 is not None and fold_pcr(old_refs) == p0 and "KTEST: ALL PASSED" in out1)
        ok2 = ("firmware reference values: vendor signature OK, SVN 2, %d PCR 0 event(s)" % len(refs) in out2
               and "machine key resealed in slot B for the new firmware (predicted PCR 0 %s" % ref_p0.hex()[:8] in out2
               and "firmware update window opened" not in out2 and removed2 and "KTEST: ALL PASSED" in out2)
        ok3 = (q0 == ref_p0 and q2 == p2 and "machine key unsealed from slot B (PCR 0, 2, 4, 7, 8 match)" in out3
               and "removed the previous seal of the machine key (slot A)" in out3
               and "firmware reference values refused: its SVN is older than the firmware SVN recorded in the TPM" in out3
               and "KTEST: F-0 PASS" in out3 and "KTEST: ALL PASSED" in out3 and attest_ok(out3))
        ok4 = "TPM refused to unseal the machine key" in out4 and "KTEST: F-0 PASS" not in out4
        print("\nkura: forged reference refused %s / resealed for the predicted PCR 0 %s / new firmware unseals without a window, old SVN refused %s"
              " / rolled-back firmware refused %s" % tuple("ok" if x else "NG" for x in (ok1, ok2, ok3, ok4)))
        ok = ok1 and ok2 and ok3 and ok4
        print("kura: firmware reference values", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-rollback":
        # SR-08：(1) ディスク全体を前の起動の後の写しに戻すと、ブロックサーバが TPM のカウンタとの違いで検知する。
        # (2) 版 2 のイメージで起動した後、版 1 のイメージはブートローダが拒む（TPM の記録）
        if not use_tpm():
            sys.exit("kura: test-rollback needs swtpm")
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        rc1, out1 = qemu(timeout=t)
        old = DISK + ".old"
        shutil.copy(DISK, old)
        rc2, out2 = qemu(timeout=t)
        shutil.copy(old, DISK)
        os.unlink(old)
        print("\nkura: replaced the disk with the copy taken after the first boot")
        rc3, out3 = qemu(timeout=t)
        disk_ok = ("KTEST: ALL PASSED" in out1 and "KTEST: ALL PASSED" in out2 and "ROLLBACK DETECTED" in out3
                   and "KTEST: F-0 PASS" not in out3)
        global IMAGE_VERSION
        IMAGE_VERSION = 2
        build()
        new_disk()
        rc4, out4 = qemu(timeout=t)
        IMAGE_VERSION = 1
        build()
        print("\nkura: booting image version 1 after version 2")
        rc5, out5 = qemu(timeout=120)
        ver_ok = ("image version 2" in out4 and "KTEST: ALL PASSED" in out4
                  and "older than the version recorded in the TPM" in out5 and "kura: Kura microkernel" not in out5)
        print("\nkura: disk rollback", "detected" if disk_ok else "NOT detected", "/ image version rollback", "refused" if ver_ok else "NOT refused")
        ok = disk_ok and ver_ok
        print("kura: rollback detection", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-drivers":
        # FR-22：virtio の代わりに NVMe（1b36:0010）と Intel 82574L（e1000e）で起動する。root task が代わりのドライバ
        # （servers/nvme・servers/e1000e、同じ ABI）を動かし、/data（暗号化・ジャーナル）とネットワークの試験がそのまま通ること
        ALT_DRIVERS = True
        build()
        new_disk()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")))
        dc = disk_check()
        print("\n".join(dc))
        ok = ("KTEST: ALL PASSED" in out and "DISK-CHECK: PASS" in dc and "HOST-HTTP: PASS" in out
              and "vblk: using the alternative driver nvme.elf" in out and "nvme: NVMe" in out and "controller ready" in out
              and "vnet: using the alternative driver e1000e.elf" in out and "e1000e: 82574L ready" in out
              and "KTEST: CON-1 PASS" in out and "KTEST: N-18 PASS" in out and "e1000e: RSS on: 2 receive queues" in out)
        print("\nkura: alternative drivers (NVMe, e1000e)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-iommu":
        # SR-03：Intel VT-d の代わりに AMD-Vi（QEMU の amd-iommu、割込みの再マップつき）で起動する。DMA の閉じ込め（I-1）、
        # 偽の MSI の拒否（I-2・MSI-CHECK）、/data とネットワークの試験がそのまま通ること
        IOMMU = "amd"
        build()
        new_disk()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")))
        dc = disk_check()
        print("\n".join(dc))
        ok = ("KTEST: ALL PASSED" in out and "DISK-CHECK: PASS" in dc and "HOST-HTTP: PASS" in out
              and "kura: IOMMU (AMD-Vi) at" in out and "interrupt remapping on (per-device tables" in out
              and "KTEST: IOMMU AMD-Vi" in out and "KTEST: I-1 PASS" in out and "KTEST: I-2 PASS" in out
              and msi_check(out) and apic_check(out) and "KTEST: CON-1 PASS" in out)
        print("\nkura: AMD-Vi (DMA and interrupt remapping)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-ipc-stress":
        # P-1 の IPC の往復（同じ空間・別の空間）を、高い優先度のスレッドが割り込む状態とそうでない状態で繰り返し、返信の取違えがないことを確かめる
        n = int(os.environ.get("KURA_IPC_STRESS", "20"))
        build(stress=n)
        new_disk()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "3000")))
        ok = "KTEST: IPC-STRESS PASS" in out and "KTEST: ALL PASSED" in out
        print("\nkura: IPC stress (%d rounds)" % n, "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-nginx":
        # T-12：本物の nginx が /srv/www のファイルをホストに返し、/data にアクセスログを書き、SIGTERM で正しく終わる
        global NGINX_MODE
        NGINX_MODE = True
        build(nginx=True)
        new_disk()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")))
        ok = ("KTEST: ALL PASSED" in out and "HOST-HTTP: PASS" in out and "KTEST: T-12-NGINX PASS" in out
              and "compat layer started for nginx-linux" in out and ring_check(out, "nginx-linux"))
        # master・worker の構成：master が worker を 2 つ fork し、要求を処理したのは worker だけ（アクセスログの行の先頭の pid）
        workers = set(re.findall(r"\[notice\] \d+#0: start worker process (\d+)", out))
        m = re.search(r"by process\(es\)((?: \d+)+); sent SIGTERM", out)
        served = set(m.group(1).split()) if m else set()
        wk = len(workers) == 2 and len(served) >= 1 and served <= workers
        print("kura: nginx workers started: %s, requests served by: %s (%s)" % (
            " ".join(sorted(workers)) or "none", " ".join(sorted(served)) or "none", "ok" if wk else "NOT the workers"))
        ok = ok and wk
        print("\nkura: T-12 (nginx)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-shim":
        # FR-01（運用）：Microsoft の鍵だけを登録した PC（db に Microsoft の UEFI CA）で、Microsoft の署名つきの shim を一段目にして
        # Kura のブートローダを起動する。Kura の db の証明書はファームウェアの db には入れず、shim の MokList（Machine Owner Key）にだけ置く。
        # ファームウェアは shim を、shim は MokList で Kura のブートローダ（.sbat 節つき）を確かめる。Kura のブートローダを直接起動すると
        # ファームウェアが拒み、MokList がなければ shim が拒む
        if not use_secureboot():
            sys.exit("kura: test-shim needs the Secure Boot OVMF")
        build()
        new_disk()
        t = int(os.environ.get("KURA_TIMEOUT", "600"))
        shim = shim_image()
        k = secureboot.keys(SB_KEYS)
        L = "EFI/BOOT/BOOTX64.EFI"
        loader = esp_files()[L]
        msv = os.path.join(BUILD, "OVMF_VARS_ms.fd")
        mokv = os.path.join(BUILD, "OVMF_VARS_mok.fd")
        shutil.copy(OVMF_VARS_MS, msv)
        # MokList は NV | BS（RT のある MokList を shim は信用しない）。中身は Kura の db の証明書の EFI_SIGNATURE_LIST
        secureboot.add_var(OVMF_VARS_MS, mokv, "MokList", secureboot.SHIM_LOCK, secureboot.NV | secureboot.BS, secureboot.esl(k["db"][1]))
        ms_db = [n for n, g, _, _ in secureboot.list_vars(msv) if n == "db"]
        vars_fd = os.path.join(BUILD, "OVMF_VARS.fd")
        shutil.copy(mokv, vars_fd)
        ESP_IMAGE = os.path.join(BUILD, "esp.img")
        KEEP_VARS = True
        try:
            files = esp_files()
            files[L] = shim
            files["EFI/BOOT/GRUBX64.EFI"] = loader
            fat_build(files, ESP_IMAGE)
            out = qemu(timeout=t)[1]
        finally:
            ESP_IMAGE = None
            KEEP_VARS = False
        until = rb"Verification failed[^\n]*\n|signature OK \(Ed25519\)"
        o1 = sb_probe("shim-direct", loader, vars_from=msv)
        o2 = sb_probe("shim-no-mok", shim, stage={"EFI/BOOT/grubx64.efi": loader}, vars_from=msv, until=until)
        o3 = sb_probe("shim-mok", shim, stage={"EFI/BOOT/grubx64.efi": loader}, vars_from=mokv, until=until)
        ok1 = ("started by shim" in out and "UEFI Secure Boot: enabled" in out and "signature OK (Ed25519)" in out
               and "KTEST: ALL PASSED" in out and bool(ms_db))
        ok2 = "Access Denied" in o1 and "KURA-BOOT" not in o1
        ok3 = "Verification failed" in o2 and "signature OK (Ed25519)" not in o2
        ok4 = "started by shim" in o3 and "signature OK (Ed25519)" in o3
        print("\nkura: boot through shim with the Kura key in MokList (full boot, ktest) %s / Kura loader without shim denied by the"
              " Microsoft-keyed firmware %s / shim refuses the loader without MokList %s / probe through shim %s"
              % tuple("ok" if x else "NG" for x in (ok1, ok2, ok3, ok4)))
        ok = ok1 and ok2 and ok3 and ok4
        print("kura: shim (Microsoft UEFI CA coexistence)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-secureboot":
        # FR-01：ファームウェア（OVMF、Secure Boot 有効、PK・KEK・db は keys/secureboot の鍵）が、db の鍵で署名したブートローダだけを動かすこと。
        # 未署名・署名した後で 1 バイト変えたもの・db にない鍵（KEK）で署名したものは Access Denied。Secure Boot の下では、
        # ブートローダは Secure Boot の署名のない新しいブートローダへの更新を拒む
        build()
        k = secureboot.keys(SB_KEYS)
        raw = secureboot.strip(open(os.path.join(BUILD, "esp", "EFI", "BOOT", "BOOTX64.EFI"), "rb").read())
        good = sign_loader(raw)
        bad = bytearray(good)
        i = bad.find(b"Kura boot loader")
        bad[i + 15] = ord("R")
        wrong = secureboot.sign(raw, k["KEK"][0], k["KEK"][1], authenticode)
        o_good = sb_probe("signed", good)
        o_unsigned = sb_probe("unsigned", raw)
        o_tampered = sb_probe("tampered", bytes(bad))
        o_wrong = sb_probe("wrong-key", wrong)
        # 署名のない版 2 を、正しい更新の申込み（開発用の Ed25519 の鍵）と一緒に置く
        v2 = secureboot.strip(build_loader(2))
        body = struct.pack("<QQ", LOADER_UPDATE_MAGIC, 2) + hashlib.sha256(v2).digest() + authenticode(v2)
        o_update = sb_probe("unsigned-update", good, {"kura/update/BOOTX64.EFI": v2, "kura/update/loader.sig": body + key().sign(body)})
        def refused(o):
            return "Access Denied" in o and "KURA-BOOT" not in o
        checks = [
            ("signed with the db key: the boot loader runs and sees Secure Boot enabled",
             "UEFI Secure Boot: enabled" in o_good and "signature OK (Ed25519)" in o_good),
            ("unsigned boot loader: refused by the firmware", refused(o_unsigned)),
            ("signed, then one byte changed: refused by the firmware", refused(o_tampered)),
            ("signed with a key that is not in db (KEK): refused by the firmware", refused(o_wrong)),
            ("staged update without a Secure Boot signature: refused by the boot loader",
             "update refused: the new boot loader has no Secure Boot signature" in o_update),
        ]
        for what, ok in checks:
            print("SB-CHECK: %s %s" % ("PASS" if ok else "FAIL", what))
        ok = all(c[1] for c in checks)
        print("\nkura: UEFI Secure Boot", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-port":
        arches = sys.argv[2:] or list(PORTS)
        res = [test_port(a) for a in arches]
        sys.exit(0 if all(res) else 1)
    elif cmd == "test-unsigned":
        build(tamper=True)
        new_disk()
        rc, out = qemu(timeout=120)
        ok = "KURA-BOOT: REFUSED" in out and "kura: Kura microkernel" not in out
        print("\nkura: T-09 (unsigned root task is refused)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
