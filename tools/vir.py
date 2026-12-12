#!/usr/bin/env python3
"""検証用 IR の出力（LR-12）：tools/vir.py

Tsurugi コンパイラが出す LLVM IR（`tsr build --release --emit-llvm`。最適化の前の、MIR の基本ブロック bbN をそのまま写した形）から、
選んだカーネルの関数を取り出し、
  1. 検証用 IR（JSON、build/verify/vir.json）：関数ごとの引数・基本ブロック・命令。呼び出し先は名前、定数は値に解決済み
  2. Coq の定義（verify/coq/gen/KuraVir.v）：各関数を N（非負の整数）の上の関数に訳したもの。64 ビットの折返し・
     シフトの幅は明示し、panic（境界・桁あふれの検査の失敗）と unreachable は None
を作る。手で写したモデル（verify/coq/*.v）ではなく、コンパイラの出力そのものについて証明できる（verify/coq/VirCap.v）。

  python3 tools/vir.py            # 生成して verify/coq/gen/KuraVir.v と build/verify/vir.json を書く
  python3 tools/vir.py --check    # 生成し、リポジトリの verify/coq/gen/KuraVir.v と同じであることを確かめる（CI）
  python3 tools/vir.py --survey   # カーネルの全関数のうち、この訳の対象（ループのない、扱える命令だけの関数）の数

訳の範囲（ここを外れる関数はエラーにする）：ループのない制御フロー、i1〜i64 の整数演算（and・or・xor・shl・lshr・add・sub・mul・
icmp の符号なしの比較と eq・ne、zext・trunc）、llvm.u{add,sub,mul}.with.overflow、alloca と定数の添字の getelementptr、
引数の構造体への読取り（書込みは戻り値の %ret だけ）、private な定数、訳す関数どうしの呼び出し、tsr_panic_msg・unreachable。
"""
import json, os, re, subprocess, sys

KURA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(KURA, "tools"))

# 訳す関数：(Tsurugi のパス, Coq の名前, 指す先を読む引数の配置 {引数: [(オフセット, 幅のビット数, Coq の名前)]})
CAP = [(0, 64, "w0"), (8, 64, "w1")]
OPTION_U64 = [(0, 8, "tag"), (8, 64, "val")]
FUNCS = [
    ("kura_kernel.object.types.Cap.new", "cap_new", {}),
    ("kura_kernel.object.types.Cap.typ", "cap_typ", {"a1": CAP}),
    ("kura_kernel.object.types.Cap.rights", "cap_rights", {"a1": CAP}),
    ("kura_kernel.object.types.Cap.size_bits", "cap_size_bits", {"a1": CAP}),
    ("kura_kernel.object.types.Cap.obj", "cap_obj", {"a1": CAP}),
    ("kura_kernel.object.types.Cap.has", "cap_has", {"a1": CAP}),
    ("kura_kernel.object.types.Cap.derive", "cap_derive", {"a1": CAP, "a3": OPTION_U64}),
]
GEN = os.path.join(KURA, "verify", "coq", "gen", "KuraVir.v")
JSON_OUT = os.path.join(KURA, "build", "verify", "vir.json")


class Unsupported(Exception):
    pass


# ---------------- LLVM IR の読取り ----------------

DEF_RE = re.compile(r'^define [^@]*?(\S+) @"?([^"(]+)"?\((.*)\)[^{]*\{$')


def parse_module(text):
    """関数（名前 → (戻りの型, 引数, ブロックの列)）と private な定数（名前 → バイト列）"""
    funcs, consts = {}, {}
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        l = lines[i]
        m = re.match(r'^@(\.const\.\d+) = private unnamed_addr constant <\{ \[(\d+) x i8\] \}> <\{ \[\d+ x i8\] c"(.*)" \}>', l)
        if m:
            consts[m.group(1)] = decode_c(m.group(3))
        m = DEF_RE.match(l)
        if m:
            ret, name, params = m.group(1), m.group(2), m.group(3)
            ps = []
            for p in split_args(params):
                pm = re.match(r'(\S+)(?: [^%]*)? %(\w+)$', p.strip())
                if not pm:
                    raise Unsupported("parameter " + p)
                ps.append((pm.group(1), pm.group(2)))
            blocks, cur = [], None
            i += 1
            while lines[i] != "}":
                s = lines[i]
                bm = re.match(r'^([\w.]+):$', s)
                if bm:
                    cur = (bm.group(1), [])
                    blocks.append(cur)
                elif s.strip():
                    cur[1].append(s.strip())
                i += 1
            funcs[name] = (ret, ps, blocks)
        i += 1
    return funcs, consts


def decode_c(s):
    out, i = bytearray(), 0
    while i < len(s):
        if s[i] == "\\":
            out.append(int(s[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(ord(s[i]))
            i += 1
    return bytes(out)


def split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "({[<":
            depth += 1
        elif ch in ")}]>":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [x.strip() for x in out]


def tsr_path(sym):
    """_Tkura_kernel.object.types.Cap.new$d5010$h... → kura_kernel.object.types.Cap.new"""
    m = re.match(r'_T(.+?)\$d\d+\$h[0-9a-f]+$', sym)
    return m.group(1) if m else None


# ---------------- 記号実行（ループのない関数を Coq の式に） ----------------

def width(ty):
    m = re.match(r'i(\d+)$', ty)
    if not m:
        raise Unsupported("type " + ty)
    return int(m.group(1))


class Ctx:
    def __init__(self, fn, funcs, consts, sigs):
        self.fn, self.funcs, self.consts, self.sigs = fn, funcs, consts, sigs
        self.n = 0
        self.calls = set()

    def fresh(self):
        self.n += 1
        return "v%d" % self.n


def translate(path, coq, layouts, funcs, consts, sigs, by_path):
    sym = by_path[path]
    ret, params, blocks = funcs[sym]
    cx = Ctx(path, funcs, consts, sigs)
    bmap = {b[0]: b[1] for b in blocks}
    # 引数：整数はそのまま、指す先を読む引数はその欄、%ret は戻り値の欄
    args, regs, has_ret = [], {}, False
    for ty, nm in params:
        if nm == "ret":
            has_ret = True
            regs["%ret"] = ("ptr", "ret", 0)
        elif ty == "ptr":
            if nm not in layouts:
                raise Unsupported("%s: pointer parameter %s without a layout" % (path, nm))
            regs["%" + nm] = ("ptr", "param:" + nm, 0)
            for off, w, fname in layouts[nm]:
                args.append(("%s_%s" % (nm, fname), w))
        else:
            regs["%" + nm] = ("int", nm, width(ty))
            args.append((nm, width(ty)))
    allocas = {}
    for ins in bmap["entry"]:
        m = re.match(r'%(\w+) = alloca \[(\d+) x i8\]', ins)
        if m:
            allocas["%" + m.group(1)] = int(m.group(2))
            regs["%" + m.group(1)] = ("ptr", "alloca:" + m.group(1), 0)
    st = {"regs": regs, "mem": {}, "ret": {}}
    body = run_block(cx, bmap, "entry", st, layouts, ret, has_ret, set())
    return {"path": path, "coq": coq, "symbol": sym, "args": args, "ret": ret, "has_ret": has_ret,
            "ret_fields": sigs[path]["ret_fields"] if path in sigs else None, "body": body,
            "blocks": [{"label": b[0], "instrs": b[1]} for b in blocks], "calls": sorted(cx.calls)}


def val(cx, st, tok, ty=None):
    tok = tok.strip()
    if tok.startswith("%"):
        if tok not in st["regs"]:
            raise Unsupported("%s: unknown value %s" % (cx.fn, tok))
        return st["regs"][tok]
    if tok in ("true", "false"):
        return ("bool", tok, 1)
    if re.match(r'-?\d+$', tok):
        n = int(tok)
        w = width(ty) if ty else 64
        if n < 0:
            n += 1 << w
        return ("int", "%d" % n, w)
    if tok.startswith("@"):
        return ("ptr", "global:" + tok[1:].strip('"'), 0)
    raise Unsupported("%s: operand %s" % (cx.fn, tok))


def as_n(v):
    if v[0] == "int":
        return v[1]
    if v[0] == "bool":
        return "(if %s then 1 else 0)" % v[1]
    raise Unsupported("expected an integer, got " + str(v))


def as_b(v):
    if v[0] == "bool":
        return v[1]
    raise Unsupported("expected a boolean, got " + str(v))


def is_const(v):
    return v[0] == "int" and re.match(r'\d+$', v[1])


def lets(binds, body):
    out = body
    for nm, e in reversed(binds):
        out = "let %s := %s in\n  %s" % (nm, e, out)
    return out


def run_block(cx, bmap, label, st, layouts, ret, has_ret, path):
    if label in path:
        raise Unsupported("%s: loop at %s" % (cx.fn, label))
    path = path | {label}
    st = {"regs": dict(st["regs"]), "mem": dict(st["mem"]), "ret": dict(st["ret"])}
    binds = []

    def bind(e, kind, w):
        nm = cx.fresh()
        binds.append((nm, e))
        return (kind, nm, w)

    for ins in bmap[label]:
        m = re.match(r'(%\w+) = (.*)$', ins)
        dst, rhs = (m.group(1), m.group(2)) if m else (None, ins)
        if re.match(r'alloca ', rhs):
            continue
        mm = re.match(r'store (\S+) (.+?), ptr (%\w+)(?:, align \d+)?$', rhs)
        if mm:
            ty, v, p = mm.group(1), mm.group(2), mm.group(3)
            v = val(cx, st, v, ty if ty != "ptr" else None)
            base, off = st["regs"][p][1], st["regs"][p][2]
            if base.startswith("alloca:"):
                st["mem"][(base, off)] = v
            elif base == "ret":
                st["ret"][off] = (v, ty)
            else:
                raise Unsupported("%s: store to %s" % (cx.fn, base))
            continue
        mm = re.match(r'load (\S+), ptr (\S+?)(?:, align \d+)?$', rhs)
        if mm:
            ty, p = mm.group(1), mm.group(2)
            pv = val(cx, st, p)
            if pv[0] != "ptr":
                raise Unsupported("%s: load through %s" % (cx.fn, p))
            base, off = pv[1], pv[2]
            if base.startswith("alloca:"):
                if (base, off) not in st["mem"]:
                    raise Unsupported("%s: load of an unwritten local %s+%d" % (cx.fn, base, off))
                v = st["mem"][(base, off)]
            elif base.startswith("param:"):
                pn = base[6:]
                f = [x for x in layouts[pn] if x[0] == off]
                if not f or ty == "ptr" or f[0][1] != width(ty):
                    raise Unsupported("%s: read of %s+%d as %s" % (cx.fn, pn, off, ty))
                v = ("int", "%s_%s" % (pn, f[0][2]), width(ty))
            elif base.startswith("global:"):
                data = cx.consts.get(base[7:])
                if data is None:
                    raise Unsupported("%s: global %s" % (cx.fn, base))
                w = width(ty)
                v = ("int", "%d" % int.from_bytes(data[off:off + w // 8], "little"), w)
            else:
                raise Unsupported("%s: load from %s" % (cx.fn, base))
            st["regs"][dst] = v
            continue
        mm = re.match(r'getelementptr inbounds i8, ptr (%\w+), i64 (\d+)$', rhs)
        if mm:
            pv = val(cx, st, mm.group(1))
            st["regs"][dst] = ("ptr", pv[1], pv[2] + int(mm.group(2)))
            continue
        mm = re.match(r'(and|or|xor|shl|lshr|add|sub|mul)(?: nuw| nsw)* (i\d+) (\S+), (\S+)$', rhs)
        if mm:
            op, ty = mm.group(1), mm.group(2)
            w = width(ty)
            a, b = val(cx, st, mm.group(3).rstrip(","), ty), val(cx, st, mm.group(4), ty)
            if a[0] == "bool" or b[0] == "bool":
                if w != 1 or op not in ("and", "or", "xor"):
                    raise Unsupported("%s: %s on i1" % (cx.fn, op))
                e = {"and": "(%s && %s)", "or": "(%s || %s)", "xor": "(xorb %s %s)"}[op] % (as_b(a), as_b(b))
                st["regs"][dst] = bind(e, "bool", 1)
                continue
            fn = {"and": "N.land", "or": "N.lor", "xor": "N.lxor", "shl": "shl%d" % w, "lshr": "N.shiftr",
                  "add": "add%d" % w, "sub": "sub%d" % w, "mul": "mul%d" % w}[op]
            if is_const(a) and is_const(b):
                st["regs"][dst] = ("int", "%d" % const_fold(op, int(a[1]), int(b[1]), w), w)
            else:
                st["regs"][dst] = bind("(%s %s %s)" % (fn, as_n(a), as_n(b)), "int", w)
            continue
        mm = re.match(r'icmp (eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge) (i\d+) (\S+), (\S+)$', rhs)
        if mm:
            op, ty = mm.group(1), mm.group(2)
            a, b = val(cx, st, mm.group(3).rstrip(","), ty), val(cx, st, mm.group(4), ty)
            if is_const(a) and is_const(b):
                x, y, w = int(a[1]), int(b[1]), width(ty)
                if op[0] == "s":
                    x = x - (1 << w) if x >> (w - 1) else x
                    y = y - (1 << w) if y >> (w - 1) else y
                r = {"eq": x == y, "ne": x != y, "ult": x < y, "ule": x <= y, "ugt": x > y, "uge": x >= y,
                     "slt": x < y, "sle": x <= y, "sgt": x > y, "sge": x >= y}[op]
                st["regs"][dst] = ("bool", "true" if r else "false", 1)
                continue
            if op[0] == "s":
                raise Unsupported("%s: signed comparison" % cx.fn)
            if a[0] == "bool" or b[0] == "bool":
                raise Unsupported("%s: comparison of i1" % cx.fn)
            x, y = as_n(a), as_n(b)
            e = {"eq": "(N.eqb %s %s)", "ne": "(negb (N.eqb %s %s))", "ult": "(N.ltb %s %s)", "ule": "(N.leb %s %s)",
                 "ugt": "(N.ltb %s %s)", "uge": "(N.leb %s %s)"}[op]
            st["regs"][dst] = bind(e % ((y, x) if op in ("ugt", "uge") else (x, y)), "bool", 1)
            continue
        mm = re.match(r'(zext|trunc) (i\d+) (\S+) to (i\d+)$', rhs)
        if mm:
            k, ft, v, tt = mm.groups()
            v = val(cx, st, v, ft)
            if k == "zext":
                if v[0] == "bool":
                    if v[1] in ("true", "false"):
                        st["regs"][dst] = ("int", "1" if v[1] == "true" else "0", width(tt))
                    else:
                        st["regs"][dst] = bind("(if %s then 1 else 0)" % v[1], "int", width(tt))
                else:
                    st["regs"][dst] = ("int", v[1], width(tt))
            else:
                if width(tt) == 1:
                    st["regs"][dst] = bind("(N.odd %s)" % as_n(v), "bool", 1)
                elif is_const(v):
                    st["regs"][dst] = ("int", "%d" % (int(v[1]) & ((1 << width(tt)) - 1)), width(tt))
                else:
                    st["regs"][dst] = bind("(N.land %s (N.ones %d))" % (as_n(v), width(tt)), "int", width(tt))
            continue
        mm = re.match(r'call \{i(\d+), i1\} @llvm\.(u)(add|sub|mul)\.with\.overflow\.i\d+\(i\d+ (\S+), i\d+ (\S+)\)$', rhs)
        if mm:
            w, op = int(mm.group(1)), mm.group(3)
            a, b = val(cx, st, mm.group(4).rstrip(","), "i%d" % w), val(cx, st, mm.group(5), "i%d" % w)
            st["regs"][dst] = ("pair", bind("(%s_ov%d %s %s)" % (op, w, as_n(a), as_n(b)), "pairv", w), w)
            continue
        mm = re.match(r'extractvalue \{i\d+, i1\} (%\w+), ([01])$', rhs)
        if mm:
            pv = st["regs"][mm.group(1)]
            if pv[0] != "pair":
                raise Unsupported("%s: extractvalue" % cx.fn)
            if mm.group(2) == "0":
                st["regs"][dst] = bind("(fst %s)" % pv[1][1], "int", pv[2])
            else:
                st["regs"][dst] = bind("(snd %s)" % pv[1][1], "bool", 1)
            continue
        mm = re.match(r'call (\S+) @"?([^"(]+)"?\((.*)\)$', rhs)
        if mm:
            rty, callee, cargs = mm.group(1), mm.group(2), split_args(mm.group(3))
            if callee == "tsr_panic_msg" or callee.startswith("tsr_panic"):
                return lets(binds, "None")
            cp = tsr_path(callee)
            if cp not in cx.sigs:
                raise Unsupported("%s: call to %s" % (cx.fn, cp or callee))
            sig = cx.sigs[cp]
            cx.calls.add(cp)
            coq_args, dest = [], None
            for (pty, pnm), a in zip(sig["params"], cargs):
                atok = a.split()[-1]
                if pnm == "ret":
                    dest = val(cx, st, atok)
                    continue
                if pty == "ptr":
                    pv = val(cx, st, atok)
                    for off, w, fname in sig["layouts"][pnm]:
                        coq_args.append(as_n(load_field(cx, st, pv, off, w, layouts)))
                else:
                    coq_args.append(as_n(val(cx, st, atok, pty)))
            r = cx.fresh()
            rest_label = None
            # 呼び出しの後の命令（同じブロックの残り）とその先を続けて訳す
            idx = bmap[label].index(ins)
            tail = bmap[label][idx + 1:]
            st2 = {"regs": dict(st["regs"]), "mem": dict(st["mem"]), "ret": dict(st["ret"])}
            if dest is not None:
                fields = sig["ret_fields"]
                names = ["%s_%d" % (r, off) for off, _ in fields]
                for (off, w), nm in zip(fields, names):
                    store_to(cx, st2, dest, off, ("int", nm, w))
                pat = "(%s)" % ", ".join(names) if len(names) > 1 else names[0]
            else:
                if dst is not None:
                    st2["regs"][dst] = ("bool", r, 1) if rty == "i1" else ("int", r, width(rty))
                pat = r
            tmp = "__cont_%d" % cx.n
            bmap[tmp] = tail
            try:
                cont = run_block(cx, bmap, tmp, st2, layouts, ret, has_ret, path)
            finally:
                del bmap[tmp]
            e = "match %s %s with Some %s => %s | None => None end" % (sig["coq"], " ".join(coq_args) if coq_args else "", pat, cont)
            return lets(binds, e)
        if rhs == "unreachable":
            return lets(binds, "None")
        mm = re.match(r'br label %([\w.]+)$', rhs)
        if mm:
            return lets(binds, run_block(cx, bmap, mm.group(1), st, layouts, ret, has_ret, path))
        mm = re.match(r'br i1 (\S+), label %([\w.]+), label %([\w.]+)(?:, !prof !\d+)?$', rhs)
        if mm:
            c = val(cx, st, mm.group(1).rstrip(","))
            a = run_block(cx, bmap, mm.group(2), st, layouts, ret, has_ret, path)
            b = run_block(cx, bmap, mm.group(3), st, layouts, ret, has_ret, path)
            if c[1] == "true":
                return lets(binds, a)
            if c[1] == "false":
                return lets(binds, b)
            return lets(binds, "if %s then\n  %s\n  else\n  %s" % (as_b(c), a, b))
        mm = re.match(r'switch (i\d+) (\S+), label %([\w.]+) \[(.*)\]$', rhs)
        if mm:
            ty, v, dflt, cases = mm.group(1), val(cx, st, mm.group(2).rstrip(","), mm.group(1)), mm.group(3), mm.group(4)
            cs = re.findall(r'i\d+ (\d+), label %([\w.]+)', cases)
            out = run_block(cx, bmap, dflt, st, layouts, ret, has_ret, path)
            for k, lb in reversed(cs):
                br = run_block(cx, bmap, lb, st, layouts, ret, has_ret, path)
                if is_const(v):
                    if int(v[1]) == int(k):
                        out = br
                    continue
                out = "if N.eqb %s %s then\n  %s\n  else\n  %s" % (as_n(v), k, br, out)
            return lets(binds, out)
        mm = re.match(r'ret (\S+)(?: (\S+))?$', rhs)
        if mm:
            if mm.group(1) == "void":
                if not has_ret:
                    return lets(binds, "Some tt")
                fields = sorted(st["ret"])
                return lets(binds, "Some (%s)" % ", ".join(as_n(st["ret"][o][0]) for o in fields))
            v = val(cx, st, mm.group(2), mm.group(1))
            return lets(binds, "Some %s" % (v[1] if v[0] == "bool" else as_n(v)))
        raise Unsupported("%s: instruction %r" % (cx.fn, ins))
    raise Unsupported("%s: block %s has no terminator" % (cx.fn, label))


def const_fold(op, a, b, w):
    m = (1 << w) - 1
    return {"and": a & b, "or": a | b, "xor": a ^ b, "shl": (a << b) & m if b < w else 0, "lshr": a >> b if b < w else 0,
            "add": (a + b) & m, "sub": (a - b) & m, "mul": (a * b) & m}[op]


def load_field(cx, st, pv, off, w, layouts):
    if pv[0] != "ptr":
        raise Unsupported("%s: pointer argument" % cx.fn)
    base, o = pv[1], pv[2] + off
    if base.startswith("param:"):
        pn = base[6:]
        f = [x for x in layouts[pn] if x[0] == o and x[1] == w]
        if not f:
            raise Unsupported("%s: pass %s+%d" % (cx.fn, pn, o))
        return ("int", "%s_%s" % (pn, f[0][2]), w)
    if base.startswith("alloca:"):
        if (base, o) not in st["mem"]:
            raise Unsupported("%s: pass of an unwritten local" % cx.fn)
        return st["mem"][(base, o)]
    raise Unsupported("%s: pass of %s" % (cx.fn, base))


def store_to(cx, st, dest, off, v):
    base, o = dest[1], dest[2] + off
    if base == "ret":
        st["ret"][o] = (v, "i%d" % v[2])
    elif base.startswith("alloca:"):
        st["mem"][(base, o)] = v
    else:
        raise Unsupported("%s: result to %s" % (cx.fn, base))


def ret_fields(funcs, sym):
    """%ret に書く欄（オフセット, 幅）：関数の中の store ... ptr %ret / gep %ret から集める"""
    ret, params, blocks = funcs[sym]
    alias = {"%ret": 0}
    out = {}
    for _, ins in blocks:
        for s in ins:
            m = re.match(r'(%\w+) = getelementptr inbounds i8, ptr %ret, i64 (\d+)$', s)
            if m:
                alias[m.group(1)] = int(m.group(2))
            m = re.match(r'store (i\d+) \S+, ptr (%\w+)', s)
            if m and m.group(2) in alias:
                out[alias[m.group(2)]] = width(m.group(1))
            m = re.match(r'call void @"?([^"(]+)"?\(ptr %ret', s)
            if m:
                return None  # 呼び出し先が書く：呼び出し先の欄を使う
    return sorted(out.items())


def generate(ll_text):
    funcs, consts = parse_module(ll_text)
    by_path = {}
    for sym in funcs:
        p = tsr_path(sym)
        if p:
            by_path.setdefault(p, sym)
    sigs = {}
    for path, coq, layouts in FUNCS:
        if path not in by_path:
            raise Unsupported("function %s not found in the compiler output" % path)
        ret, params, _ = funcs[by_path[path]]
        sigs[path] = {"coq": coq, "params": params, "layouts": layouts, "ret_fields": None}
    # %ret の欄：自分で書く関数から先に決め、呼び出し先に任せる関数は呼び出し先の欄を引き継ぐ
    for _ in range(len(FUNCS)):
        for path, coq, layouts in FUNCS:
            sym = by_path[path]
            if any(nm == "ret" for _, nm in funcs[sym][1]) and sigs[path]["ret_fields"] is None:
                rf = ret_fields(funcs, sym)
                if rf is None:
                    for _, ins in funcs[sym][2]:
                        for s in ins:
                            m = re.match(r'call void @"?([^"(]+)"?\(ptr %ret', s)
                            if m and tsr_path(m.group(1)) in sigs:
                                rf = sigs[tsr_path(m.group(1))]["ret_fields"]
                sigs[path]["ret_fields"] = rf
    out = []
    for path, coq, layouts in FUNCS:
        out.append(translate(path, coq, layouts, funcs, consts, sigs, by_path))
    return out


PRELUDE = """(** 自動生成（tools/vir.py、LR-12）：編集しないこと。
    Tsurugi コンパイラが出した LLVM IR（tsr build --release --emit-llvm）から、カーネルの関数を N の上の関数に訳したもの。
    整数は幅 w ビットの符号なしの値（0 以上 2^w 未満）として N で表し、演算の折返しは明示する。
    None は panic（実行時の検査の失敗）か unreachable。 *)

From Coq Require Import NArith Bool.
Open Scope N_scope.

Definition shl64 (a b : N) : N := N.land (N.shiftl a b) (N.ones 64).
Definition shl32 (a b : N) : N := N.land (N.shiftl a b) (N.ones 32).
Definition shl8 (a b : N) : N := N.land (N.shiftl a b) (N.ones 8).
Definition add64 (a b : N) : N := (a + b) mod 2 ^ 64.
Definition sub64 (a b : N) : N := (a + (2 ^ 64 - b)) mod 2 ^ 64.
Definition mul64 (a b : N) : N := (a * b) mod 2 ^ 64.
Definition add_ov64 (a b : N) : N * bool := ((a + b) mod 2 ^ 64, 2 ^ 64 <=? a + b).
Definition sub_ov64 (a b : N) : N * bool := ((a + (2 ^ 64 - b)) mod 2 ^ 64, a <? b).
Definition mul_ov64 (a b : N) : N * bool := ((a * b) mod 2 ^ 64, 2 ^ 64 <=? a * b).
"""


def to_coq(fs):
    out = [PRELUDE]
    for f in fs:
        args = " ".join("(%s : N)" % nm for nm, _ in f["args"])
        if f["has_ret"]:
            n = len(f["ret_fields"])
            rty = " * ".join(["N"] * n) if n > 1 else "N"
        elif f["ret"] == "i1":
            rty = "bool"
        elif f["ret"] == "void":
            rty = "unit"
        else:
            rty = "N"
        out.append("(** %s（%s） *)" % (f["path"], f["symbol"]))
        out.append("Definition %s %s : option (%s) :=\n  %s.\n" % (f["coq"], args, rty, f["body"]))
    return "\n".join(out)


def compiler_ir():
    import kura
    tsr = kura.TSR
    out = os.path.join(KURA, "build", "verify", "kernel.ll")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    r = subprocess.run([tsr, "build", "--release", "--emit-llvm", out], cwd=os.path.join(KURA, "kernel"),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        sys.exit("vir: tsr build failed:\n" + r.stdout.decode())
    return open(out).read()


def survey(ll_text):
    funcs, consts = parse_module(ll_text)
    ok, bad, reasons = 0, 0, {}
    for sym, (ret, params, blocks) in funcs.items():
        p = tsr_path(sym)
        if not p or not p.startswith("kura_kernel."):
            continue
        bmap = {b[0]: b[1] for b in blocks}
        # 引数・呼び出し先を自身だけの閉じた形で訳せるかを見る（指す先の配置は、読む欄から推す）
        layouts = {}
        for ty, nm in params:
            if ty == "ptr" and nm != "ret":
                layouts[nm] = [(o, 64, "f%d" % o) for o in range(0, 4096, 8)]
        try:
            sigs = {p: {"coq": "f", "params": params, "layouts": layouts, "ret_fields": [(0, 64)]}}
            translate(p, "f", layouts, funcs, consts, sigs, {p: sym})
            ok += 1
        except (Unsupported, KeyError, ValueError, IndexError) as e:
            bad += 1
            k = re.sub(r'^[^:]*: ', '', str(e)).split(" ")[0]
            reasons[k] = reasons.get(k, 0) + 1
        except RecursionError:
            bad += 1
            reasons["depth"] = reasons.get("depth", 0) + 1
    return ok, bad, reasons


def main():
    sys.setrecursionlimit(20000)
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    ll = compiler_ir()
    if mode == "--survey":
        ok, bad, reasons = survey(ll)
        print("VIR-SURVEY: %d kernel function(s) translate on their own, %d do not" % (ok, bad))
        for k, n in sorted(reasons.items(), key=lambda x: -x[1])[:12]:
            print("  %5d  %s" % (n, k))
        return
    try:
        fs = generate(ll)
    except Unsupported as e:
        sys.exit("vir: " + str(e))
    text = to_coq(fs)
    os.makedirs(os.path.dirname(JSON_OUT), exist_ok=True)
    with open(JSON_OUT, "w") as f:
        json.dump([{k: v for k, v in x.items() if k != "body"} for x in fs], f, indent=1, ensure_ascii=False)
    if mode == "--check":
        cur = open(GEN).read() if os.path.exists(GEN) else ""
        if cur != text:
            with open(GEN + ".new", "w") as f:
                f.write(text)
            sys.exit("VIR-CHECK: FAIL %s differs from the compiler output (new version in %s.new): "
                     "update it with python3 tools/vir.py and re-check the proofs" % (os.path.relpath(GEN, KURA), os.path.relpath(GEN, KURA)))
        print("VIR-CHECK: PASS %d function(s) in %s match the compiler output" % (len(fs), os.path.relpath(GEN, KURA)))
        return
    os.makedirs(os.path.dirname(GEN), exist_ok=True)
    with open(GEN, "w") as f:
        f.write(text)
    print("vir: wrote %s (%d functions) and %s" % (os.path.relpath(GEN, KURA), len(fs), os.path.relpath(JSON_OUT, KURA)))


if __name__ == "__main__":
    main()
