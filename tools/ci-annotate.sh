#!/usr/bin/env bash
# GitHub Actions 用：コマンドを動かし、失敗したら出力の要所をエラーの注記（annotation）として出す。
# 注記はプルリクエストの画面と checks の API で見られる（ログ全体を開かなくても原因が分かる）。
#   1 つ目：最後の 80 行（監査ログの 1 行ずつの記録 "audit: #..." は量が多いので除く）
#   2 つ目：パニック・失敗・再起動・故障などを含む行（最後の 60 行）
#   tools/ci-annotate.sh <名前> <コマンド...>
set -uo pipefail
name=$1; shift
log=$(mktemp)
"$@" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
enc() { sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | python3 -c 'import sys; print(sys.stdin.read().replace("%", "%25").replace("\r", "").replace("\n", "%0A"), end="")'; }
if [ "$rc" -ne 0 ]; then
    echo "::error title=${name} failed (exit ${rc}), last 80 lines::$(grep -v '^audit: #' "$log" | tail -n 80 | enc)"
    echo "::error title=${name}: key lines::$(grep -Ei 'panic|fail|error|restart|crash|fault|timed out|stopped|FUZZ|forged|MSI|I-2' "$log" | grep -v '^audit: #' | tail -n 60 | enc)"
fi
rm -f "$log"
exit "$rc"
