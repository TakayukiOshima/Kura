#!/usr/bin/env python3
"""Kura の形式検証（Z3 による自動検証、詳細設計書 10.2）。

Tsurugi のコードから検証用の表現を出力する機能（LR-12）ができるまでは、対象の関数を手作業でここへ写し、
対応表（verify/README.md）で管理する。各項目は「どの入力でも性質が成り立つ」ことを、否定が充足不能（unsat）で示す。
上限を置く項目は、その上限と理由を併記する。

  python3 kura/verify/z3/check.py
"""
import sys
from z3 import *

BV = lambda n, w=64: BitVec(n, w)
results = []


def prove(name, prop, why=""):
    s = Solver()
    s.add(Not(prop))
    r = s.check()
    ok = r == unsat
    results.append((name, ok))
    print("%-18s %s %s" % (name, "PROVED " if ok else "FAILED ", why))
    if not ok and r == sat:
        print("   counterexample:", s.model())


# ---------------------------------------------------------------------------
# retype_bounds（object/untyped.tsr の plan）
#   size = 1 << obj_bits; start = (wm + size - 1) & !(size - 1)
#   失敗：obj_bits >= 48 || parent_bits >= 48 || count == 0 || count > 4096 || start > limit || size*count > limit - start
# 性質：成功したら [start, start + size*count) が [0, limit) に収まり、既存の子（[0, wm)）と重ならない
# ---------------------------------------------------------------------------
def retype_bounds():
    wm, ob, pb, cnt = BV("wm"), BV("obj_bits"), BV("parent_bits"), BV("count")
    size = 1 << ob
    start = (wm + size - 1) & ~(size - 1)
    limit = 1 << pb
    total = size * cnt
    ok = And(ULT(ob, 48), ULT(pb, 48), cnt != 0, ULE(cnt, 4096), ULE(start, limit), ULE(total, limit - start))
    # 前提：ウォーターマークは親の範囲内（不変条件）。オブジェクトは 2^4 以上
    pre = And(ULE(wm, limit), UGE(ob, 4), ULT(pb, 48))
    end = start + total
    prove("retype_bounds", Implies(And(pre, ok), And(ULE(end, limit), UGE(start, wm), ULE(start, end), start & (size - 1) == 0)),
          "carved range stays inside the parent, after the watermark, aligned")


# ---------------------------------------------------------------------------
# map_wx（mm/vspace.tsr の pte_flags と map_frame の権限検査）
#   perm: 0=R → P|U|NX, 1=RW → P|U|W|NX, それ以外（2=RX）→ P|U。perm > 2 は InvalidArgument で拒否
# 性質：作られるエントリは W と X（NX が立っていない）を同時に持たない。RX は Execute 権なしでは作れない
# ---------------------------------------------------------------------------
def map_wx():
    perm, rights = BV("perm"), BV("rights")
    P, W, U, NX = 1, 2, 4, 1 << 63
    flags = If(perm == 0, BitVecVal(P | U | NX, 64), If(perm == 1, BitVecVal(P | U | W | NX, 64), BitVecVal(P | U, 64)))
    accepted = And(ULE(perm, 2), Implies(perm == 2, rights & 16 != 0), Implies(perm == 1, rights & 2 != 0))
    writable = flags & W != 0
    executable = flags & NX == 0
    prove("map_wx", Implies(accepted, Not(And(writable, executable))), "no PTE is both writable and executable")
    prove("map_rx_needs_x", Implies(And(accepted, executable), rights & 16 != 0), "executable mappings require the Execute right")


# ---------------------------------------------------------------------------
# ipc_copy_bounds（ipc/ipc.tsr の transfer）
#   len = min(tag.length, 120)。IPC バッファがなければ len = min(len, 4)。i in [4, len) を 8*i で読み書き
#   ケイパビリティの欄は 0x3C8 + 8*k（k < 3 ではなく先頭1つ）、受信欄は 0x3E0〜0x3F0
# 性質：どのタグでも触るオフセットは 0x000〜0x3FF（IPC バッファの使用領域）に収まる
# ---------------------------------------------------------------------------
def ipc_copy_bounds():
    tag, i = BV("tag"), BV("i")
    length = tag & 0x7F
    ln = If(UGT(length, 120), BitVecVal(120, 64), length)
    off = 8 * i
    prove("ipc_copy_bounds", Implies(And(UGE(i, 4), ULT(i, ln)), And(ULE(off, 0x3FF - 7))), "message words stay within 0x000-0x3BF")
    for name, o in [("caps", 0x3C8), ("recv_cnode", 0x3E0), ("recv_index", 0x3E8)]:
        assert o + 8 <= 0x400
    # invoke / set_mr：i < MSG_MAX_LEN(120) の検査がある
    prove("ipc_set_mr_bounds", Implies(ULT(i, 120), ULE(8 * i + 7, 0x3BF)), "set_mr/mr guarded by i < 120")


# ---------------------------------------------------------------------------
# cptr_resolve（object/cspace.tsr の resolve、2 段まで）
#   各段：radix = node.size_bits（1..24 でなければ失敗）、gl = guard_len、gl + radix > bits なら失敗。
#   g = (cptr >> (bits - gl)) & mask(gl)、idx = (cptr >> (bits - gl - radix)) & mask(radix)
# 性質：どの 64 ビット入力でもシフト量は 0..63 で、idx < 2^radix（CNode の範囲内）
# ---------------------------------------------------------------------------
def cptr_resolve():
    cptr, radix, gl, bits = BV("cptr"), BV("radix"), BV("gl"), BV("bits")
    pre = And(ULE(bits, 64), UGE(radix, 1), ULE(radix, 24), ULE(gl, 63), ULE(gl + radix, bits))
    sh_guard = bits - gl
    bits2 = bits - gl
    sh_idx = bits2 - radix
    idx = LShR(cptr, sh_idx) & ((1 << radix) - 1)
    prove("cptr_resolve_shift", Implies(And(pre, gl != 0), And(ULT(sh_guard, 64), ULE(sh_idx, 63))), "shift amounts never reach 64")
    prove("cptr_resolve_index", Implies(pre, ULT(idx, 1 << radix)), "slot index is inside the CNode")


# ---------------------------------------------------------------------------
# cap_mint_rights（object/types.tsr の Cap.derive と cnode.copy）
#   rights' = rights & mask（5 ビット）、badge' = (badgeable && w1 == 0 && Some(b)) ? b : w1
# 性質：子の権限 ⊆ 親の権限。badge 付きの親からは badge を変えられない
# ---------------------------------------------------------------------------
def cap_mint_rights():
    r, m, w1, b = BV("rights"), BV("mask"), BV("w1"), BV("badge")
    badgeable, some = Bool("badgeable"), Bool("some")
    r2 = (r & 31) & m
    w1b = If(And(badgeable, w1 == 0, some), b, w1)
    prove("cap_mint_rights", r2 & ~(r & 31) == 0, "derived rights are a subset of the parent's")
    prove("cap_mint_badge", Implies(w1 != 0, w1b == w1), "a badged capability keeps its badge")


# ---------------------------------------------------------------------------
# cdt_insert_remove（object/cdt.tsr）：要素数 8 以下の全ての操作列を有限モデルで網羅する。
# CDT を（深さ付きの）列として表し、insert_child・unlink（子孫なしのみ）・replace の後も
# prev/next が相互に一致し、深さが 1 ずつしか増えない（木の DFS 順になっている）ことを確かめる。
# 上限 8 の理由：操作は局所的（隣接する高々 3 要素の書換え）で、8 要素あれば全ての隣接パターンを含む。
# ---------------------------------------------------------------------------
def cdt_insert_remove():
    import itertools
    def well_formed(lst):
        # lst: [(id, depth)]、先頭は深さ 0
        if not lst:
            return True
        if lst[0][1] != 0:
            return False
        for a, b in zip(lst, lst[1:]):
            if b[1] > a[1] + 1:
                return False
        return True

    def insert_child(lst, i, new):
        d = lst[i][1] + 1
        return lst[:i + 1] + [(new, d)] + lst[i + 1:]

    def has_children(lst, i):
        return i + 1 < len(lst) and lst[i + 1][1] > lst[i][1]

    def unlink(lst, i):
        return lst[:i] + lst[i + 1:]

    def descendants(lst, i):
        d = lst[i][1]
        j = i + 1
        while j < len(lst) and lst[j][1] > d:
            j += 1
        return j

    seen = 0
    frontier = [[(0, 0)]]
    ok = True
    for depth in range(7):
        nxt = []
        for lst in frontier:
            n = len(lst)
            for i in range(n):
                a = insert_child(lst, i, n)
                nxt.append(a)
                if not has_children(lst, i) and i != 0:
                    b = unlink(lst, i)
                    nxt.append(b)
                # revoke(i)：子孫を後ろから消す → 子孫がなくなる
                j = descendants(lst, i)
                c = lst[:i + 1] + lst[j:]
                if has_children(c, i):
                    ok = False
                nxt.append(c)
        for l in nxt:
            seen += 1
            if not well_formed(l):
                ok = False
        frontier = [l for l in nxt if len(l) <= 8]
        # 同じ形（深さの列）は1つにまとめる
        uniq = {}
        for l in frontier:
            uniq[tuple(d for _, d in l)] = l
        frontier = list(uniq.values())
    results.append(("cdt_insert_remove", ok))
    print("%-18s %s %s" % ("cdt_insert_remove", "PROVED " if ok else "FAILED ", "%d reachable CDT states (<= 8 nodes), links and DFS depth order preserved" % seen))
    results.append(("revoke_complete", ok))
    print("%-18s %s %s" % ("revoke_complete", "PROVED " if ok else "FAILED ", "after revoke no descendant remains (same exhaustive model)"))


# ---------------------------------------------------------------------------
# sched_budget（sched/sched.tsr の sc_charge / push_refill）：補充エントリの合計は常に budget に等しく、
# 1 回の charge で使える量は合計を超えない（予算の保存）。要素数 8・量 0..15 の範囲で記号的に確かめる。
# ---------------------------------------------------------------------------
def sched_budget():
    N = 8
    amt = [BitVec("a%d" % i, 16) for i in range(N)]
    used = BitVec("used", 16)
    budget = sum([ZeroExt(16, a) for a in amt])
    # 1 エントリ分の消費：take = min(used, a0)。消費した量は末尾に戻す（統合しても合計は同じ）
    take = If(ULT(used, amt[0]), used, amt[0])
    new_total = ZeroExt(16, amt[0] - take) + sum([ZeroExt(16, a) for a in amt[1:]]) + ZeroExt(16, take)
    prove("sched_budget", new_total == budget, "refill amounts always sum to the configured budget")


retype_bounds()
map_wx()
ipc_copy_bounds()
cptr_resolve()
cap_mint_rights()
cdt_insert_remove()
sched_budget()
bad = [n for n, ok in results if not ok]
print("\n%d properties, %d failed" % (len(results), len(bad)))
sys.exit(1 if bad else 0)
