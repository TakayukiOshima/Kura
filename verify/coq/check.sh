#!/usr/bin/env bash
# Coq の証明を検査する（SR-12）。coqc（Coq 8.18 で確認）が要る：apt-get install coq
# 各ファイルをコンパイルし、Admitted・admit・Axiom を使っていないこと、主な定理が公理に頼っていないことを確かめる。
set -euo pipefail
cd "$(dirname "$0")"
command -v coqc >/dev/null || { echo "coq: coqc not found (apt-get install coq)" >&2; exit 2; }
# gen/KuraVir.v は tools/vir.py がコンパイラの出力から作る（LR-12）。VirCap.v はその上の証明
FILES="CdtList CdtLinks Fastpath Rights KuraVir VirCap Assumptions"
if grep -nE '\b(Admitted|admit|Axiom|Parameter|Hypothesis)\b' *.v gen/*.v | grep -v '^Assumptions.v'; then
    echo "coq: unfinished proof or axiom" >&2; exit 1
fi
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
for f in $FILES; do
    if [ -f "$f.v" ]; then cp "$f.v" "$out/"; else cp "gen/$f.v" "$out/"; fi
done
cd "$out"
for f in $FILES; do
    coqc -Q . Kura "$f.v" > "$f.log" 2>&1 || { cat "$f.log"; echo "coq: $f.v failed" >&2; exit 1; }
done
n=$(grep -c 'Closed under the global context' Assumptions.log || true)
want=$(grep -c '^Print Assumptions' Assumptions.v)
if [ "$n" != "$want" ]; then cat Assumptions.log; echo "coq: $((want - n)) theorem(s) depend on axioms" >&2; exit 1; fi
echo "COQ: PASS ($want theorems, no axioms; $(coqc --version | head -1))"
