#!/usr/bin/env bash
# Kura の CI（NR-03）。GitHub Actions（.github/workflows/ci.yml）と手元の両方で同じものを動かす。
#   tools/ci.sh unit         ホストの単体テスト（カーネル・ABI・暗号・libos。ファジング 3 種を含む）、カーネルに間接分岐がないことの検査と unsafe の監査、
#                            コンパイラの出力から作る検証用 IR が verify/coq/gen と一致することの検査（LR-12）と Coq の証明の検査（verify/coq/check.sh、coqc が要る）、
#                            再現可能ビルドの検証（LR-11：別の場所・別の環境で 2 回ビルドし直し、起動イメージが 1 バイトも違わないこと）
#   tools/ci.sh integration  QEMU での結合テストの一式（test・NUMA・永続化・改ざん・未署名・TPM の封印と巻き戻し・ブートローダの更新・nginx・1 コア・2 コア・
#                            AArch64 と RISC-V への移植（LR-10））
#   tools/ci.sh fuzz         QEMU でのファジング（カーネル・IPC・サーバと Linux 互換レイヤ）と、ホストでのカバレッジに導かれたファジング
#                            （tools/covfuzz.py：パケット・ディスクの形式・ブロックサーバのジャーナル・カーネル・Linux 互換。
#                            被験物ごとに KURA_COVFUZZ_SECS 秒、既定 60）
#   tools/ci.sh all          全部
# Tsurugi コンパイラは環境変数 TSR、PATH の tsr、../tsurugi/target/release/tsr の順に探す（tools/kura.py と同じ）。
set -euo pipefail
cd "$(dirname "$0")/.."
KURA=$(pwd)

if [ -z "${TSR:-}" ]; then
    if command -v tsr >/dev/null; then TSR=$(command -v tsr)
    elif [ -x ../tsurugi/target/release/tsr ]; then TSR=$(cd ../tsurugi/target/release && pwd)/tsr
    else echo "ci: Tsurugi compiler (tsr) not found; set TSR" >&2; exit 2; fi
fi
export TSR

PACKAGES="abi boot compat/linux crypto kernel libos root servers/audit servers/blk servers/drv servers/fs servers/keys
servers/attest servers/net servers/ntp servers/tpm servers/vblk servers/vnet servers/nvme servers/e1000e servers/vcon
tests/fuzz tests/ktest
kernel/port/aarch64 kernel/port/riscv64 libos/port/aarch64 libos/port/riscv64 tests/ptest/aarch64 tests/ptest/riscv64"

unit() {
    for p in kernel abi crypto libos; do
        echo "== tsr test: $p"
        (cd "$KURA/$p" && "$TSR" test)
    done
    echo "== kernel: no indirect branches (retpoline, Spectre v2)"
    python3 tools/kura.py check-indirect
    echo "== kernel: capabilities cannot be duplicated (LR-05)"
    python3 tools/kura.py check-cap
    echo "== verification IR from the compiler output (LR-12)"
    python3 tools/vir.py --check
    echo "== formal proofs (Coq, SR-12)"
    verify/coq/check.sh
    echo "== tsr audit: every unsafe site has a SAFETY comment"
    # ブートローダは生成物の boot/src/pubkey.tsr（開発用の鍵の公開鍵、git に入れない）を使うので、きれいなチェックアウトでは先に作る
    python3 tools/kura.py key
    local bad=0
    for p in $PACKAGES; do
        local out
        out=$(cd "$KURA/$p" && "$TSR" audit 2>&1) || { echo "$out"; echo "ci: tsr audit failed in $p" >&2; bad=1; continue; }
        # 「N unsafe site(s), M with a SAFETY comment」で N != M なら不合格
        if echo "$out" | grep -E '^[a-z_]+: [0-9]+ unsafe site' | awk '{ if ($2 != $5) bad=1 } END { exit bad }'; then :; else
            echo "$out" | grep -E 'unsafe site'
            echo "ci: unsafe without SAFETY comment in $p" >&2; bad=1
        fi
    done
    [ $bad = 0 ] || return 1
    echo "== reproducible build (LR-11)"
    python3 tools/kura.py repro
}

integration() {
    python3 tools/kura.py test
    for i in 1 2 3; do python3 tools/kura.py test-numa; done
    python3 tools/kura.py test-persist
    python3 tools/kura.py test-tamper
    python3 tools/kura.py test-unsigned
    python3 tools/kura.py test-secureboot
    python3 tools/kura.py test-tpm-seal
    python3 tools/kura.py test-rollback
    python3 tools/kura.py test-loader-update
    python3 tools/kura.py test-dbx
    python3 tools/kura.py test-sb-rotate
    python3 tools/kura.py test-shim
    python3 tools/kura.py test-fw-update
    python3 tools/kura.py test-fw-ref
    python3 tools/kura.py test-nginx
    python3 tools/kura.py test-drivers
    python3 tools/kura.py test-iommu
    KURA_SMP=1 KURA_IPC_STRESS=6 python3 tools/kura.py test-ipc-stress
    KURA_SMP=1 python3 tools/kura.py test
    KURA_SMP=2 python3 tools/kura.py test
    python3 tools/kura.py test-port aarch64 riscv64
}

fuzz() {
    python3 tools/kura.py test-fuzz
    python3 tools/covfuzz.py ci "${KURA_COVFUZZ_SECS:-60}"
}

case "${1:-all}" in
    unit) unit ;;
    integration) integration ;;
    fuzz) fuzz ;;
    all) unit; integration; fuzz ;;
    *) echo "usage: tools/ci.sh [unit|integration|fuzz|all]" >&2; exit 2 ;;
esac
echo "ci: ${1:-all} PASSED"
