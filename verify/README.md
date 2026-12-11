# Kura の形式検証（SR-12、詳細設計書 10.2）

Tsurugi のコードから検証用の表現を出力する機能（LR-12）ができるまでは、対象の関数を手作業で写し、下の対応表で管理します。
コードを変えたら、対応する記述も更新してください。

## Z3（自動検証）：`python3 verify/z3/check.py`

| 検証項目 | 対象（kernel/src） | 性質 | 結果 |
|---|---|---|---|
| retype_bounds | `object/untyped.tsr` の `plan` | 切り出し範囲が親の範囲内・ウォーターマーク以降・整列 | 証明 |
| map_wx / map_rx_needs_x | `mm/vspace.tsr` の `pte_flags`・`map_frame` | W と X を同時に持つエントリを作らない。実行可能には Execute 権が要る | 証明 |
| ipc_copy_bounds / ipc_set_mr_bounds | `ipc/ipc.tsr` の `transfer`・`mr`・`set_mr` | どのタグでも IPC バッファの使用領域の外を読み書きしない | 証明 |
| cptr_resolve_shift / cptr_resolve_index | `object/cspace.tsr` の `resolve` | どの 64 ビット入力でもシフト量は 64 未満、添字は CNode の範囲内 | 証明 |
| cap_mint_rights / cap_mint_badge | `object/types.tsr` の `Cap.derive` | 子の権限 ⊆ 親の権限。badge 付きの親から badge を変えられない | 証明 |
| cdt_insert_remove / revoke_complete | `object/cdt.tsr`・`object/cnode.tsr` の `revoke` | 8 要素以下の到達可能な全状態（4,414）でリンクと深さ順が保たれ、revoke 後に子孫が残らない | 有限モデルで網羅 |
| sched_budget | `sched/sched.tsr` の `sc_charge` | 補充エントリの合計は常に予算に等しい | 証明 |

上限の理由：cdt_insert_remove は各操作が隣接する高々 3 要素だけを書き換えるため、8 要素で全ての隣接パターンを含みます。
上限なしの証明は下の Coq で行っています。

## Coq（証明）：`verify/coq/check.sh`

Coq 8.18（`apt-get install coq`）。`check.sh` は全ファイルをコンパイルし、`Admitted`・`admit`・`Axiom` がないこと、
主な定理（`Assumptions.v`）が公理に頼っていないこと（`Print Assumptions` が Closed under the global context）を確かめます。CI の unit で毎回動きます。

| ファイル | 対象（kernel/src） | 定理 | 内容 |
|---|---|---|---|
| `CdtList.v` | `object/cdt.tsr`・`object/cnode.tsr` の `revoke` | insert_child_wf・unlink_wf・replace_wf | CDT を（CTE, 深さ）の列として、挿入・子孫のない CTE の取外し・Move の後も DFS 順（先頭の深さ 0、深さは 1 ずつしか増えない）が保たれる。要素数の上限なし（Z3 の cdt_insert_remove は 8 要素まで） |
| | | revoke_step_leaf・revoke_result・revoke_complete・revoke_wf | revoke のループ（`last_descendant` を `delete_leaf` で消すことの繰返し）は毎回子孫のない CTE を消し（delete_leaf の前提）、要素数の回数で止まり、結果は子孫の並びをちょうど取り除いた列で、子孫は残らず DFS 順も保たれる |
| `CdtLinks.v` | `object/cdt.tsr` の `insert_child`・`unlink`・`replace` | insert_child_repr・unlink_repr・replace_repr | CTE の欄（prev・next・深さ）を写した書換えの後、リンクが列の操作の結果をちょうど表す（各 CTE の prev は前、next は次、両端は 0、同じ CTE は 2 度現れない）。外した CTE の欄は 0 |
| `Fastpath.v` | `syscall.tsr` の `direct_switch`、`sched/sched.tsr` の `enqueue`・`dequeue`・`highest_priority`・`pick_next` | fast_restores・fast_is_highest・fast_eq_slow・slow_restores_when_alone・fast_tie | fastpath_equiv：キューに入れて直ちに外すと元に戻る。fastpath が動かすスレッドは実行可能なスレッドの中で最も高い優先度を持つ。同じ優先度の他のスレッドがなければ fastpath と slowpath の結果（キューと次に動くスレッド）は一致する。あるときの違いは同じ優先度の中の順番だけ |
| `Rights.v` | `object/types.tsr` の `Cap.derive` | chain_rights_subset・chain_badge_fixed・chain_badge_first | derive を何回重ねても子孫の権限は根の権限の部分集合。一度付いた badge は後の連鎖で変わらない |

モデルは Z3・TLA+ と同じく手作業で写したもので、Tsurugi のコードとの対応は上の表で管理します（自動の出力は LR-12）。

## TLA+（モデル検査）

```bash
java -cp tla2tools.jar tlc2.TLC -workers 4 KuraCap
```

（`KuraSmpSync` は `.cfg` の `SPECIFICATION FairSpec` で公平性付きの仕様を検査し、`PROPERTIES` の時相の性質も確かめる）

| 仕様 | 性質 | 結果（TLC） |
|---|---|---|
| `tla/KuraCap.tla` | Mint・Delete・Revoke を任意の順で：権限が増えない、親は生きている、Revoke 後に子孫なし | 8,779 状態、違反なし |
| `tla/KuraSmpSync.tla` | ビッグカーネルロック（チケットロック）・スレッドの退避の要求・ロックを取らない syscall（PR-10）・ロックを放した後の出口の処理（CR3・FS・CET・タイマの書込み）：行き詰まらない、解放した TCB をどのコアも使わない（ロックなしの syscall が書く TCB、出口の処理が読む TCB も含む）、ロックは 1 コアだけ、待つコアの番号は重ならない、ロックを待つコアはいずれ取る（弱い公平性の下の NoStarvation、3 コア・2 スレッド） | 65,273 状態、違反なし。要求元が待たずに解放する誤った版では NoUseAfterFree の違反を、IPI が届いていてもロックなしの syscall を出し続けられる版では NoStarvation の違反を、出口の処理中のコアを待たずに解放する版では ExitReadsLive の違反を検出する |
| `tla/KuraIpcTimeout.tla` | 期限切れのスレッドだけが Timeout で起き、待ち行列とタイムアウト待ちの両方から外れる | 2,474 状態、違反なし |

## fastpath_equiv について

実装は fastpath でも通常経路と同じ `ipc.send` を呼び、実行キューの出し入れだけを省くため、両者の状態の差は
「実行キューに入って直ちに出る」ことと、同じ優先度のスレッドがあるときにどれを先に動かすかだけです（`Fastpath.v`）。
