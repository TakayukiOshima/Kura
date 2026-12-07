#!/usr/bin/env bash
# GitHub Actions 用：コマンドを動かし、失敗したら出力の最後の 60 行をエラーの注記（annotation）として出す。
# 注記はプルリクエストの画面と checks の API で見られる（ログ全体を開かなくても原因が分かる）。
#   tools/ci-annotate.sh <名前> <コマンド...>
set -uo pipefail
name=$1; shift
log=$(mktemp)
"$@" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ]; then
    msg=$(tail -n 60 "$log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | python3 -c 'import sys; print(sys.stdin.read().replace("%", "%25").replace("\r", "").replace("\n", "%0A"), end="")')
    echo "::error title=${name} failed (exit ${rc}), last 60 lines::${msg}"
fi
rm -f "$log"
exit "$rc"
