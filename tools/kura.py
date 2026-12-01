#!/usr/bin/env python3
"""Kura のビルド・イメージ作成・QEMU 実行（tools/kura.py）

  python3 tools/kura.py build            # 全パッケージをビルドし、署名付きの起動イメージ（build/esp）を作る
  python3 tools/kura.py run              # QEMU（OVMF）で起動し、シリアル出力を表示する
  python3 tools/kura.py test             # 結合テスト（ktest）を QEMU で実行し、結果を判定する
  python3 tools/kura.py test-numa        # 4 コア・2 NUMA ノードで結合テストと NUMA の配置の検査を行う（T-13）
  python3 tools/kura.py test-unsigned    # 改ざんした initrd で起動し、ブートローダが拒否することを確かめる（T-09）

QEMU のコア数は環境変数 KURA_SMP（既定 4）で変えられる。

署名鍵（開発用）は keys/dev_ed25519.pem に作る（リポジトリには入れない）。公開鍵はブートローダに埋め込む。
"""
import hashlib, os, struct, subprocess, sys, shutil, time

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
IMAGE_VERSION = 1
# initrd に入れるもの：(initrd 内の名前, パッケージのディレクトリ)
PROGRAMS = [("root.elf", "root"), ("audit.elf", "servers/audit"), ("drv.elf", "servers/drv"), ("fs.elf", "servers/fs"),
            ("net.elf", "servers/net"), ("keys.elf", "servers/keys"), ("linux.elf", "compat/linux"), ("ktest.elf", "tests/ktest")]
EXTRA = [("policy.toml", "policy.toml"), ("www/index.html", "rootfs/www/index.html")]  # (initrd 内の名前, ファイル)


def sh(cmd, cwd=None):
    r = subprocess.run(cmd, cwd=cwd)
    if r.returncode != 0:
        sys.exit("command failed: " + " ".join(cmd))


def key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    if not os.path.exists(KEY):
        os.makedirs(os.path.dirname(KEY), exist_ok=True)
        k = Ed25519PrivateKey.generate()
        with open(KEY, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(KEY, 0o600)
    with open(KEY, "rb") as f:
        k = serialization.load_pem_private_key(f.read(), None)
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    src = "//! ブートローダに埋め込む署名検証用の公開鍵（tools/kura.py が生成する。手で編集しない）\npub const PUBKEY: [32]u8 = [" + ", ".join("0x%02x" % b for b in pub) + "]\n"
    p = os.path.join(KURA, "boot", "src", "pubkey.tsr")
    if not os.path.exists(p) or open(p).read() != src:
        with open(p, "w") as f:
            f.write(src)
    return k


def build_pkg(d, release=True):
    sh([TSR, "build"] + (["--release"] if release else []), cwd=os.path.join(KURA, d))
    prof = "release" if release else "debug"
    return os.path.join(KURA, d, "target", prof)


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


def build_linux_test():
    """Linux 互換レイヤの試験用プログラム（libc なしの静的 x86-64 Linux 実行ファイル）"""
    out = os.path.join(BUILD, "hello-linux")
    os.makedirs(BUILD, exist_ok=True)
    sh(["clang", "--target=x86_64-linux-gnu", "-static", "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-O2", "-fno-pic", "-Wl,--build-id=none", "-o", out, os.path.join(KURA, "tests", "linux", "hello.c")])
    return out


def build(tamper=False):
    k = key()
    kernel = os.path.join(build_pkg("kernel"), "kura_kernel")
    loader = os.path.join(build_pkg("boot"), "kura_boot.efi")
    files = []
    for name, d in PROGRAMS:
        files.append((name, open(os.path.join(build_pkg(d), "kura_" + os.path.basename(d)), "rb").read()))
    for name, p in EXTRA:
        files.append((name, open(os.path.join(KURA, p), "rb").read()))
    files.append(("hello-linux", open(build_linux_test(), "rb").read()))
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
    shutil.copy(loader, os.path.join(esp, "EFI", "BOOT", "BOOTX64.EFI"))
    shutil.copy(kernel, os.path.join(esp, "kura", "kernel.elf"))
    open(os.path.join(esp, "kura", "initrd.img"), "wb").write(initrd)
    open(os.path.join(esp, "kura", "boot.sig"), "wb").write(sig)
    print("kura: image ready: kernel %d bytes, initrd %d bytes (%d files)" % (len(kimg), len(initrd), len(files)))


# NUMA の試験（T-13）：4 コア・2 ノード（各 512 MiB）
NUMA_ARGS = ["-object", "memory-backend-ram,size=512M,id=m0", "-object", "memory-backend-ram,size=512M,id=m1",
             "-numa", "node,nodeid=0,cpus=0-1,memdev=m0", "-numa", "node,nodeid=1,cpus=2-3,memdev=m1"]


def qemu(timeout=120, extra=(), mem="512", smp=None):
    vars_fd = os.path.join(BUILD, "OVMF_VARS.fd")
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", vars_fd)
    cmd = ["qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-m", mem, "-smp", smp or os.environ.get("KURA_SMP", "4"), "-nographic", "-no-reboot",
           "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
           "-drive", "if=pflash,format=raw,file=" + vars_fd,
           "-drive", "format=raw,file=fat:rw:" + os.path.join(BUILD, "esp"),
           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-serial", "mon:stdio", "-net", "none"] + list(extra)
    if os.path.exists("/dev/kvm"):
        cmd[1:1] = ["-enable-kvm"]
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
    try:
        while True:
            b = p.stdout.read1(4096) if hasattr(p.stdout, "read1") else p.stdout.read(1)
            if not b:
                break
            out += b
            sys.stdout.write(b.decode("utf-8", "replace").replace("\x1b", ""))
            sys.stdout.flush()
    finally:
        p.wait()
        timer.cancel()
    # isa-debug-exit：書いた値 v に対して終了コード (v << 1) | 1
    return p.returncode, out.decode("utf-8", "replace")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "build"
    if cmd == "build":
        build()
    elif cmd == "run":
        build()
        qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "300")))
    elif cmd == "test":
        build()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")))
        ok = "KTEST: ALL PASSED" in out and "LINUX-TEST: done, 0 failure(s)" in out and "hello-linux exited with status 0" in out
        print("\nkura: integration test", "PASSED" if ok else "FAILED", "(qemu exit %d)" % rc)
        sys.exit(0 if ok else 1)
    elif cmd == "test-numa":
        build()
        rc, out = qemu(timeout=int(os.environ.get("KURA_TIMEOUT", "600")), extra=NUMA_ARGS, mem="1G", smp="4")
        ok = ("KTEST: ALL PASSED" in out and "2 NUMA node(s)" in out and "per-core data placement OK" in out
              and "NUMA MISMATCH" not in out)
        print("\nkura: T-13 (NUMA, 4 cores / 2 nodes)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    elif cmd == "test-unsigned":
        build(tamper=True)
        rc, out = qemu(timeout=120)
        ok = "KURA-BOOT: REFUSED" in out and "kura: Kura microkernel" not in out
        print("\nkura: T-09 (unsigned root task is refused)", "PASSED" if ok else "FAILED")
        sys.exit(0 if ok else 1)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
