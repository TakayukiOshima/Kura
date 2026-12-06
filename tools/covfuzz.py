#!/usr/bin/env python3
"""カバレッジに導かれたファジング（ホストで、サーバの本物のプログラムを動かす）

  python3 tools/covfuzz.py build  [net|fs ...]          被験物を作る（target/covfuzz/<名前>/kfuzz）
  python3 tools/covfuzz.py seeds                        種のコーパスを作り直す（tests/corpus/<名前>）
  python3 tools/covfuzz.py run    <名前> [秒] [kfuzz の引数...]   ファジングする（見つけた入力は target/covfuzz/<名前>/crashes）
  python3 tools/covfuzz.py repro  <名前> <入力>          1 つの入力を動かし、サーバの出力を見せる（-v -v で要求と返事も）
  python3 tools/covfuzz.py cover  <名前>                種とファジングで溜めたコーパスで届いた辺の割合を、ソースの関数ごとに見せる
  python3 tools/covfuzz.py ci     [秒]                  CI 用：全部の被験物を作って、それぞれ決まった時間ファジングする

仕組み
  1. サーバを `tsr build --release --emit-llvm` で LLVM IR にする（Kura の実機と同じソース、同じ最適化）。
  2. IR の中の inline asm（syscall・rdtsc・cpuid）を、ホストの関数（tools/fuzz/kfuzz.c の kf_syscall など）の
     呼出しに置き換え、_start を kura_server_start に、ターゲットを x86_64-pc-linux-gnu に変える。
  3. abi と libos の定数・ServerInfo の構造体から C のヘッダ（kura_gen.h）を作る。
  4. clang の -fsanitize-coverage=trace-pc-guard,trace-cmp で計測を入れ、kfuzz.c（ファザと Kura の IPC の再現）と
     被験物ごとの tools/fuzz/target_<名前>.c（入力の形）とつなぐ。
"""
import os
import re
import shutil
import struct
import subprocess
import sys

KURA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TSR = os.environ.get("TSR", os.path.join(os.path.dirname(KURA), "tsurugi", "target", "release", "tsr"))
FUZZ = os.path.join(KURA, "tools", "fuzz")
OUT = os.path.join(KURA, "target", "covfuzz")
CORPUS = os.path.join(KURA, "tests", "corpus")
TARGETS = {"net": "servers/net", "fs": "servers/fs"}


def find_tool(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    sys.exit("covfuzz: none of %s found" % ", ".join(names))


# ---------------- 定数と構造体 → C のヘッダ ----------------
CONST_RE = re.compile(r"^pub const ([A-Z0-9_]+): (u8|u16|u32|u64|usize) = ([0-9A-Za-z_ x+*<>()|-]+)$")


def consts(path, env):
    out = []
    for line in open(path, encoding="utf-8"):
        m = CONST_RE.match(line.strip())
        if not m:
            continue
        name = m.group(1)
        expr = re.sub(r"(?<=[0-9A-Fa-f])_(?=[0-9A-Fa-f])", "", m.group(3))
        try:
            v = eval(expr, {"__builtins__": {}}, env)
        except Exception:
            continue
        env[name] = v
        out.append((name, v))
    return out


def struct_fields(path, name):
    src = open(path, encoding="utf-8").read()
    m = re.search(r"pub struct %s \{(.*?)\n\}" % name, src, re.S)
    fields = []
    for line in m.group(1).splitlines():
        f = re.match(r"\s*pub (\w+): (\[(\d+)\])?(u8|u16|u32|u64)\s*$", line)
        if f:
            fields.append((f.group(1), int(f.group(3)) if f.group(3) else 0, f.group(4)))
        elif line.strip().startswith("pub "):
            sys.exit("covfuzz: cannot translate field %r of %s" % (line.strip(), name))
    return fields


def gen_header(path):
    env = {}
    lines = ["/* tools/covfuzz.py が abi/src/lib.tsr と libos/src/server.tsr から作ったもの。手で直さない */",
             "#ifndef KURA_GEN_H", "#define KURA_GEN_H", "#include <stdint.h>"]
    seen = set()
    for src in ("abi/src/lib.tsr", "libos/src/server.tsr", "libos/src/sys.tsr"):
        for n, v in consts(os.path.join(KURA, src), env):
            if n in seen:
                continue
            seen.add(n)
            lines.append("#define K_%s 0x%xull" % (n, v & 0xFFFFFFFFFFFFFFFF))
    lines.append("typedef struct {")
    for n, cnt, ty in struct_fields(os.path.join(KURA, "libos/src/server.tsr"), "ServerInfo"):
        lines.append("    uint%s_t %s%s;" % (ty[1:], n, "[%d]" % cnt if cnt else ""))
    lines.append("} ServerInfo;")
    lines.append("#endif")
    open(path, "w").write("\n".join(lines) + "\n")


# ---------------- IR の書き換え ----------------
ASM_CALL = re.compile(r'(%[\w.]+ = )?call (\w+) asm sideeffect "((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\(([^)]*)\)')


def transform_ir(ir):
    ir = re.sub(r'target triple = "[^"]*"', 'target triple = "x86_64-pc-linux-gnu"', ir)
    ir = re.sub(r'target datalayout = "[^"]*"\n', "", ir)
    ir = ir.replace("define void @_start(", "define void @kura_server_start(")
    # 被験物の memcpy などは、ホストの C ライブラリと名前がぶつからないよう内側だけのものにする
    for f in ("memcpy", "memset", "memmove", "memcmp"):
        ir = ir.replace("define weak ptr @%s(" % f, "define internal ptr @%s_kura(" % f)
        ir = ir.replace("define weak i32 @%s(" % f, "define internal i32 @%s_kura(" % f)
        ir = re.sub(r"@%s\(" % f, "@%s_kura(" % f, ir)
        ir = ir.replace("define internal ptr @%s_kura_kura(" % f, "define internal ptr @%s_kura(" % f)
    unknown = []

    def repl(m):
        assign, ty, body, _cons, args = m.groups()
        assign = assign or ""
        if "syscall" in body:
            return "call void @kf_syscall(%s)" % args
        if body.startswith("rdtsc"):
            return "%scall i64 @kf_rdtsc()" % assign
        if "cpuid" in body:
            return "%scall %s @kf_apic()" % (assign, ty)
        if body.strip() == "ud2":
            return "call void @llvm.trap()"
        if body.strip() in ("pause", "hlt"):
            return "call void @kf_nop()"
        unknown.append(body)
        return m.group(0)

    ir = ASM_CALL.sub(repl, ir)
    if unknown:
        sys.exit("covfuzz: inline asm the host cannot run: %s" % sorted(set(unknown)))
    ir += ("\ndeclare void @kf_syscall(i64)\ndeclare i64 @kf_rdtsc()\ndeclare i64 @kf_apic()\n"
           "declare void @kf_nop()\ndeclare void @llvm.trap()\n")
    return ir


def build(name):
    d = TARGETS[name]
    out = os.path.join(OUT, name)
    os.makedirs(out, exist_ok=True)
    ll = os.path.join(out, "server.ll")
    subprocess.run([TSR, "build", "--release", "--emit-llvm", ll], cwd=os.path.join(KURA, d), check=True,
                   stdout=subprocess.DEVNULL)
    host_ll = os.path.join(out, "server_host.ll")
    open(host_ll, "w").write(transform_ir(open(ll, encoding="utf-8").read()))
    gen_header(os.path.join(out, "kura_gen.h"))
    clang = find_tool(["clang-18", "clang"])
    cov = ["-fsanitize-coverage=trace-pc-guard,trace-cmp,pc-table"]
    defs = []
    if name == "fs":
        img = os.path.join(out, "base.img")
        open(img, "wb").write(kurafs_image())
        defs = ['-DKF_DISK="%s"' % img]
    objs = []
    # 関数ごとのカバレッジが分かるよう、clang ではインライン展開しない（Tsurugi が -O2 で済ませた分はそのまま）
    for src, flags in ((host_ll, cov + ["-O1", "-fno-inline", "-Wno-override-module"]),
                       (os.path.join(FUZZ, "kfuzz.c"), ["-O2"]),
                       (os.path.join(FUZZ, "target_%s.c" % name), ["-O2"] + defs)):
        o = os.path.join(out, os.path.basename(src) + ".o")
        inc = ["-I", out, "-I", FUZZ] if src.endswith(".c") else []
        subprocess.run([clang, "-c", "-g", "-fno-pie", "-Wall", "-Wno-unused-function"] + inc + flags +
                       [src, "-o", o], check=True)
        objs.append(o)
    exe = os.path.join(out, "kfuzz")
    subprocess.run([clang, "-no-pie", "-g"] + objs + ["-o", exe], check=True)
    print("covfuzz: built %s" % os.path.relpath(exe, KURA))
    return exe


# ---------------- 種 ----------------
def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


OUR_MAC = bytes.fromhex("525400123456")
PEER_MAC = bytes.fromhex("525400abcdef")
OUR_IP = bytes([10, 0, 2, 15])
PEER_IP = bytes([10, 0, 2, 2])
OUR_LL = bytes.fromhex("fe80000000000000505400fffe123456")
PEER_LL = bytes.fromhex("fe800000000000000000000000000002")


def eth(t, payload, dst=OUR_MAC):
    return dst + PEER_MAC + struct.pack("!H", t) + payload


def ipv4(proto, payload, ident=1, frag=0, dst=OUR_IP):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, frag, 64, proto, 0, PEER_IP, dst)
    return h + payload   # チェックサムはファザが書き直す


def ipv6(nh, payload, src=PEER_LL, dst=OUR_LL, hop=255):
    return struct.pack("!IHBB", 0x60000000, len(payload), nh, hop) + src + dst + payload


def tcp(sport, dport, seq, ack, flags, opts=b"", data=b"", win=65535):
    off = (20 + len(opts)) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off << 4, flags, win, 0, 0) + opts + data


def udp(sport, dport, data):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def frame(f, raw=False, ack=False):
    return bytes([(0x80 if raw else 0) | (0x40 if ack else 0)]) + struct.pack("<H", len(f)) + f


def app(badge_idx, label, mrs=(0, 0, 0, 0), data=b""):
    data = data + b"\0" * (-len(data) % 4)
    return bytes([4, badge_idx, label - 0x100]) + struct.pack("<4I", *mrs) + bytes([len(data) // 4]) + data


def pull(slot=0):
    return bytes([6, slot])


def wait_ms(ms):
    return bytes([5, min(ms, 256) - 1])


def net_seeds():
    S = {}
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, PEER_MAC, PEER_IP, b"\0" * 6, OUR_IP)
    S["arp_request"] = frame(eth(0x0806, arp, b"\xff" * 6)) + pull()
    S["icmp_echo"] = frame(eth(0x0800, ipv4(1, struct.pack("!BBHHH", 8, 0, 0, 7, 1) + b"ping" * 8))) + pull() + pull(1)
    opts = bytes([2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7])
    syn = tcp(40000, 443, 1000, 0, 0x02, opts)
    # 接続の番号（Accept の戻り値）は 4（起動時の待受 3 つの次）
    S["tcp_syn_443"] = (frame(eth(0x0800, ipv4(6, syn))) + pull() +
                        frame(eth(0x0800, ipv4(6, tcp(40000, 443, 1001, 0, 0x10))), ack=True) +
                        frame(eth(0x0800, ipv4(6, tcp(40000, 443, 1001, 0, 0x18, data=b"GET / HTTP/1.0\r\n\r\n"))), ack=True) +
                        app(0, 0x101, (0, 0, 0, 0)) + app(0, 0x103, (4, 100, 0, 0)) + app(0, 0x102, (4, 16, 0, 0), b"HTTP/1.0 200 OK\r\n") +
                        pull(1) + wait_ms(200) + pull(2) +
                        frame(eth(0x0800, ipv4(6, tcp(40000, 443, 1019, 0, 0x11))), ack=True) + app(0, 0x104, (4, 0, 0, 0)) + pull(3))
    # 共有リング：接続を受けてリング 0 に結び付け、受信を読ませ、アプリが書いた（とする）送信を Kick で送らせる
    hs = (frame(eth(0x0800, ipv4(6, tcp(40002, 443, 7000, 0, 0x02, opts)))) + pull(4) +
          frame(eth(0x0800, ipv4(6, tcp(40002, 443, 7001, 0, 0x10))), ack=True) + app(0, 0x101))
    S["tcp_ring"] = (hs + app(0, 0x117, (4, 0, 0, 0)) +
                     frame(eth(0x0800, ipv4(6, tcp(40002, 443, 7001, 0, 0x18, data=b"ring data " * 30))), ack=True) +
                     bytes([0x86, 0, 0, 16]) + struct.pack("<4I", 0, 0, 300, 0) + app(0, 0x118, (4, 0, 0, 0)) + pull(5) + pull(6) +
                     app(0, 0x105, (4, 0, 0, 0)) + app(0, 0x104, (4, 0, 0, 0)) + pull(7))
    # SACK：大きく送らせ、相手は最初のセグメントを落としたことにして後ろの範囲を SACK で知らせる
    sack_opt = lambda l, r: bytes([1, 1, 5, 10]) + struct.pack("!II", l, r)
    S["tcp_sack"] = (hs + app(0, 0x102, (4, 900, 0, 0), b"A" * 900) + app(0, 0x102, (4, 900, 0, 0), b"B" * 900) +
                     app(0, 0x102, (4, 900, 0, 0), b"C" * 900) + pull(8) + pull(9) + pull(10) +
                     frame(eth(0x0800, ipv4(6, tcp(40002, 443, 7001, 0, 0x10, sack_opt(0x1000, 0x2000)))), ack=False) * 3 +
                     wait_ms(250) + pull(11) + bytes([7, 10]) + pull(12))
    S["udp_8080"] = (frame(eth(0x0800, ipv4(17, udp(5353, 8080, b"hello udp")))) +
                     app(2, 0x10B, (2, 100, 0, 0)) + app(2, 0x10A, (2, 4 | (5353 << 16), 0x0A000202, 0), b"pong") + pull())
    big = udp(6000, 8080, bytes(range(256)) * 8)
    S["ipv4_fragments"] = (frame(eth(0x0800, ipv4(17, big[:1480], ident=77, frag=0x2000))) +
                           frame(eth(0x0800, ipv4(17, big[1480:], ident=77, frag=1480 // 8))) + app(2, 0x10B, (2, 3000, 0, 0)))
    # IPv6：近隣要請（自分のリンクローカル）、ルータ広告（プレフィックス）、エコー、TCP の SYN、断片の UDP
    ns = struct.pack("!BBHI", 135, 0, 0, 0) + OUR_LL + bytes([1, 1]) + PEER_MAC
    S["ipv6_ns"] = frame(eth(0x86DD, ipv6(58, ns))) + pull()
    pio = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 86400, 14400, 0) + bytes.fromhex("20010db8000000010000000000000000")
    ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + bytes([1, 1]) + PEER_MAC + pio + struct.pack("!BBHI", 5, 1, 0, 1500)
    S["ipv6_ra"] = frame(eth(0x86DD, ipv6(58, ra, dst=bytes.fromhex("ff020000000000000000000000000001")),
                             bytes.fromhex("333300000001"))) + wait_ms(100) + pull() + app(0, 0x115)
    S["ipv6_echo"] = frame(eth(0x86DD, ipv6(58, struct.pack("!BBHHH", 128, 0, 0, 9, 1) + b"v6ping" * 4, hop=64))) + pull()
    S["ipv6_tcp_syn"] = (frame(eth(0x86DD, ipv6(6, tcp(40001, 80, 5000, 0, 0x02, opts), hop=64))) + pull() +
                         frame(eth(0x86DD, ipv6(6, tcp(40001, 80, 5001, 0, 0x18, data=b"x" * 100), hop=64)), ack=True) +
                         app(1, 0x101, (1, 0, 0, 0)) + app(1, 0x103, (4, 1000, 0, 0)) + app(1, 0x113, (4, 0, 0, 0)) + pull(1))
    u = udp(6001, 8080, b"F" * 2000)
    fh = lambda off, more: struct.pack("!BBHI", 17, 0, (off << 3) | more, 0xbeef)
    S["ipv6_frag_udp"] = (frame(eth(0x86DD, ipv6(44, fh(0, 1) + u[:1232], hop=64))) +
                          frame(eth(0x86DD, ipv6(44, fh(1232 // 8, 0) + u[1232:], hop=64))) + app(2, 0x111, (2, 3000, 0, 0)))
    S["loopback_stream"] = (app(3, 0x106, (443, 0, 0, 0)) + app(0, 0x101) + app(3, 0x102, (2, 8, 0, 0), b"loopback") +
                            app(0, 0x103, (3, 100, 0, 0)) + app(3, 0x104, (2, 0, 0, 0)))
    S["tcp_connect"] = app(3, 0x106, (80, 0x0A000202, 0, 0)) + pull() + wait_ms(100) + pull() + bytes([7, 20]) + pull()
    S["dhcp_offer"] = frame(eth(0x0800, ipv4(17, udp(67, 68, bytes([2, 1, 6, 0]) + b"\0" * 12 + OUR_IP + b"\0" * 8 + OUR_MAC +
                                                      b"\0" * 202 + bytes([99, 130, 83, 99, 53, 1, 2, 1, 4, 255, 255, 255, 0, 3, 4]) +
                                                      PEER_IP + bytes([54, 4]) + PEER_IP + bytes([51, 4, 0, 1, 0, 0, 255])),
                                            dst=b"\xff" * 4), b"\xff" * 6))
    return S


# ---------------- KuraFS の像（servers/fs/src/kfs.tsr の形） ----------------
def kurafs_image(nb=128):
    BS, ISIZE, DESIZE = 4096, 128, 64
    ninodes = 1024
    bm_blocks = (nb + 32767) // 32768
    in_start = 1 + bm_blocks
    in_blocks = ninodes * ISIZE // BS
    data = in_start + in_blocks
    img = bytearray(nb * BS)
    struct.pack_into("<QQQQQQQQQ", img, 0, 0x313053464152554B, 1, nb, ninodes, 1,
                     bm_blocks, in_start, in_blocks, data)
    used = set(range(data))
    nxt = [data]

    def alloc():
        b = nxt[0]
        nxt[0] += 1
        used.add(b)
        return b

    def inode(i, t, size, blocks):
        o = in_start * BS + i * ISIZE
        struct.pack_into("<IIQQ", img, o, t, 1, size, 1700000000 * 10**9)
        for k, b in enumerate(blocks[:20]):
            struct.pack_into("<I", img, o + 24 + 4 * k, b)
        if len(blocks) > 20:
            ind = alloc()
            struct.pack_into("<I", img, o + 104, ind)
            for k, b in enumerate(blocks[20:]):
                struct.pack_into("<I", img, ind * BS + 4 * k, b)

    def file(i, content):
        blocks = []
        for k in range(0, len(content), BS):
            b = alloc()
            img[b * BS:b * BS + len(content[k:k + BS])] = content[k:k + BS]
            blocks.append(b)
        inode(i, 1, len(content), blocks)

    def dirent(entries):
        raw = bytearray()
        for name, ino, t in entries:
            nb_ = name.encode()
            raw += struct.pack("<IBB2x", ino, len(nb_), t) + nb_.ljust(56, b"\0")
        return bytes(raw)

    def directory(i, entries, slack=0):
        raw = dirent(entries) + b"\0" * (DESIZE * slack)
        b = alloc()
        img[b * BS:b * BS + len(raw)] = raw
        inode(i, 2, len(raw), [b])

    directory(1, [("hello.txt", 2, 1), ("dir", 3, 2), ("empty", 5, 1)], slack=1)
    file(2, b"hello, KuraFS\n")
    directory(3, [("big.bin", 4, 1)])
    file(4, bytes((i * 7) & 0xFF for i in range(24 * BS + 100)))   # 間接ブロックを使う
    inode(5, 1, 0, [])
    for b in list(used) + list(range(nb, bm_blocks * 32768)):
        img[1 * BS + b // 8] |= 1 << (b % 8)
    return bytes(img)


def fs_req(badge, label, mrs=(0, 0, 0, 0), data=b"", flags=0):
    return bytes([4 | flags, badge, label - 0x200]) + struct.pack("<4H", *(tuple(mrs) + (0, 0, 0, 0))[:4]) + bytes([len(data)]) + data


def disk_patch(block, off, data):
    return bytes([0, block, off & 0xFF, off >> 8, len(data)]) + data


def fs_seeds():
    S = {}
    O_W, O_C, O_T, O_D = 1, 2, 4, 16
    S["read_hello"] = fs_req(0, 0x200, (0, 0), b"hello.txt") + fs_req(0, 0x201, (1, 0, 0, 100)) + fs_req(0, 0x203, (1,)) + fs_req(0, 0x204, (1,))
    S["read_big"] = (fs_req(0, 0x200, (0, 0), b"dir/big.bin") + fs_req(0, 0x201, (1, 0, 0, 900)) +
                     fs_req(0, 0x201, (1, 90, 0, 900), flags=0x20) + fs_req(0, 0x201, (1, 1, 0, 900), flags=0x20))
    S["readdir"] = (fs_req(0, 0x205, (0,), b"") + fs_req(0, 0x206, (0, 1)) + fs_req(0, 0x206, (1, 1)) + fs_req(0, 0x206, (2, 1)) +
                    fs_req(0, 0x205, (0,), b"dir") + fs_req(0, 0x206, (0, 2)))
    S["create_write"] = (fs_req(0, 0x200, (0, O_W | O_C), b"new.txt") + fs_req(0, 0x202, (1, 0, 20, 0), b"0123456789abcdefghij") +
                         fs_req(0, 0x202, (1, 1, 20, 0), b"x" * 20, flags=0x20) + fs_req(0, 0x20B, (1,)) + fs_req(0, 0x207, (1, 10)) +
                         fs_req(0, 0x201, (1, 0, 0, 100)) + fs_req(0, 0x204, (1,)))
    S["mkdir_rename_unlink"] = (fs_req(0, 0x209, (0,), b"sub") + fs_req(0, 0x200, (0, O_W | O_C | O_T), b"sub/f") +
                                fs_req(0, 0x20A, (0, 0), b"sub/f|g") + fs_req(0, 0x208, (0,), b"g") + fs_req(0, 0x208, (0,), b"sub") +
                                fs_req(0, 0x208, (0,), b"dir"))
    S["truncate_big"] = (fs_req(0, 0x200, (0, O_W), b"dir/big.bin") + fs_req(0, 0x207, (1, 5000)) + fs_req(0, 0x207, (1, 2), flags=0x20) +
                         fs_req(0, 0x201, (1, 1, 0, 64), flags=0x20))
    S["corrupt_dir"] = disk_patch(34, 4, bytes([200, 9])) + S["readdir"]
    # dir（inode 3）の大きさが 2^40：ない名前を探すとディレクトリの終わりまで走査する
    S["corrupt_size"] = disk_patch(2, 128 * 3 + 8, struct.pack("<Q", 1 << 40)) + S["readdir"] + fs_req(0, 0x200, (0, 0), b"dir/missing")
    S["io_errors"] = bytes([2, 3]) + S["create_write"]
    S["small_disk"] = bytes([3, 6]) + S["read_hello"]
    # hello.txt（inode 2）の最初のブロックがスーパーブロックを指す、間接ブロックが inode 表を指す、領域の位置が壊れている
    S["corrupt_pointer"] = (disk_patch(2, 128 * 2 + 24, struct.pack("<I", 0)) + disk_patch(2, 128 * 4 + 104, struct.pack("<I", 3)) +
                            fs_req(0, 0x200, (0, O_W), b"hello.txt") + fs_req(0, 0x202, (1, 0, 8, 0), b"KURAFS00") +
                            fs_req(0, 0x200, (0, O_W), b"dir/big.bin") + fs_req(0, 0x202, (2, 1, 16, 0), b"y" * 16, flags=0x20))
    S["damaged_superblock"] = disk_patch(0, 48, struct.pack("<Q", 1 << 62)) + S["read_hello"]
    S["unformatted"] = disk_patch(0, 0, b"\0" * 8) + S["create_write"]
    return S


def write_seeds():
    for name, seeds in (("net", net_seeds()), ("fs", fs_seeds())):
        d = os.path.join(CORPUS, name)
        if os.path.isdir(d):
            shutil.rmtree(d)
        os.makedirs(d)
        for k, v in seeds.items():
            open(os.path.join(d, k), "wb").write(v)
        print("covfuzz: %d seeds in %s" % (len(seeds), os.path.relpath(d, KURA)))


def run(name, secs, extra):
    exe = os.path.join(OUT, name, "kfuzz")
    if not os.path.exists(exe):
        build(name)
    args = [exe, "-t", str(secs), "-c", os.path.join(OUT, name, "crashes"), "-o", os.path.join(OUT, name, "queue")] + extra
    args.append(os.path.join(CORPUS, name))
    if os.path.isdir(os.path.join(OUT, name, "queue")):
        args.append(os.path.join(OUT, name, "queue"))
    return subprocess.run(args).returncode


def cover(name):
    exe = os.path.join(OUT, name, "kfuzz")
    out = os.path.join(OUT, name, "coverage.txt")
    dirs = [os.path.join(CORPUS, name)] + [d for d in [os.path.join(OUT, name, "queue")] if os.path.isdir(d)]
    subprocess.run([exe, "-C", out] + dirs, check=True)
    rows = [l.split() for l in open(out)]
    sym = find_tool(["llvm-symbolizer-18", "llvm-symbolizer"])
    # 辺の位置は呼出し命令の直後なので 1 引いて引く
    q = "".join("0x%x\n" % (int(a, 16) - 1) for _, a in rows)
    res = subprocess.run([sym, "--obj", exe, "--functions=linkage", "--no-demangle"], input=q, capture_output=True, text=True).stdout
    blocks = [b.split("\n") for b in res.strip().split("\n\n")]
    # IR にデバッグ情報はないので、関数（Tsurugi の名前 _T<モジュール>.<関数>$d…）ごと・モジュールごとにまとめる
    per = {}
    for (hit, _), b in zip(rows, blocks):
        m = re.match(r"_T([\w.]+)\.(\w+)", b[0])
        key = (m.group(1), m.group(2)) if m else ("(top)", b[0])
        if key[0].startswith("kura_libos") or key[0].startswith("std"):
            continue
        h, t = per.get(key, (0, 0))
        per[key] = (h + int(hit), t + 1)
    tot_h = sum(h for h, _ in per.values())
    tot = sum(t for _, t in per.values())
    mods = {}
    for (mo, fn), (h, t) in per.items():
        a, c = mods.get(mo, (0, 0))
        mods[mo] = (a + h, c + t)
    for mo, (h, t) in sorted(mods.items()):
        print("%5.1f%%  %4d/%-4d  %s" % (100.0 * h / t, h, t, mo))
    print("functions never reached:")
    for (mo, fn), (h, t) in sorted(per.items()):
        if h == 0:
            print("    %s.%s (%d)" % (mo, fn, t))
    print("covfuzz: %s: %d of %d edges (%.1f%%), details in %s" % (name, tot_h, tot, 100.0 * tot_h / max(tot, 1), os.path.relpath(out, KURA)))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cmd = sys.argv[1]
    if cmd == "build":
        for n in sys.argv[2:] or TARGETS:
            build(n)
    elif cmd == "seeds":
        write_seeds()
    elif cmd == "run":
        sys.exit(run(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 60, sys.argv[4:]))
    elif cmd == "repro":
        exe = os.path.join(OUT, sys.argv[2], "kfuzz")
        sys.exit(subprocess.run([exe, "-r", sys.argv[3]]).returncode)
    elif cmd == "cover":
        cover(sys.argv[2])
    elif cmd == "ci":
        secs = float(sys.argv[2]) if len(sys.argv) > 2 else 60
        bad = 0
        for n in TARGETS:
            build(n)
            shutil.rmtree(os.path.join(OUT, n, "queue"), ignore_errors=True)
            shutil.rmtree(os.path.join(OUT, n, "crashes"), ignore_errors=True)
            rc = subprocess.run([os.path.join(OUT, n, "kfuzz"), "-t", str(secs), "-s", os.environ.get("KURA_COVFUZZ_SEED", "1"),
                                 "-c", os.path.join(OUT, n, "crashes"), os.path.join(CORPUS, n)]).returncode
            print("covfuzz: %s: %s" % (n, "ok" if rc == 0 else "FAILED (see target/covfuzz/%s/crashes)" % n))
            bad |= rc != 0
        sys.exit(1 if bad else 0)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
