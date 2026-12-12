# Kura の形式検証（SR-12、詳細設計書 10.2）

Z3・TLA+ と Coq のモデル（`CdtList.v` など）は対象の関数を手作業で写したもので、下の対応表で管理します。コードを変えたら、対応する記述も更新してください。
一部の関数は、手で写さずにコンパイラの出力から自動で作った定義について証明しています（下の「検証用 IR」、LR-12）。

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

| `VirCap.v` | `object/types.tsr` の `Cap.derive`（と呼び出す `Cap.new`・`typ`・`rights`・`size_bits`・`obj`）。**コンパイラの出力から自動で訳した定義**（`gen/KuraVir.v`） | cap_derive_spec・cap_derive_fields・impl_chain_some・impl_chain_rights_subset・impl_chain_badge_fixed・impl_badge_only_when_allowed | 64 ビットの値と正しい Option の判別子なら panic せずに返し、子の権限は `Rights.v` の derive_rights（親の権限 & mask）、種別・size_bits・オブジェクトは親と同じ、badge は derive_badge。生成されたコードを何回重ねても権限は根の部分集合で、一度付いた badge は変わらない。badge が付くのは Endpoint・Notification で badge がまだないときだけ |

`VirCap.v` 以外のモデルは Z3・TLA+ と同じく手作業で写したもので、Tsurugi のコードとの対応は上の表で管理します。

## 検証用 IR（LR-12）：`python3 tools/vir.py`

`tools/vir.py` は Tsurugi コンパイラが出す LLVM IR（`tsr build --release --emit-llvm`。最適化の前の、MIR の基本ブロックをそのまま写した形）から、
選んだカーネルの関数を取り出して次を作ります。

- `build/verify/vir.json`：関数ごとの引数・基本ブロック・命令（呼び出し先は名前、定数は値に解決済み）
- `verify/coq/gen/KuraVir.v`：各関数を N の上の Coq の関数に訳したもの。alloca を通る値は記号実行で追い、64 ビットの折返し・
  シフトの幅を明示し、panic（実行時の検査の失敗）と unreachable は `None` にする。引数の構造体は読む欄（`Cap` は w0・w1）に分ける

CI（`tools/ci.sh unit`）は毎回 `python3 tools/vir.py --check` で、今のコンパイラの出力から作り直したものがリポジトリの
`gen/KuraVir.v` と 1 文字も違わないことを確かめてから、その上の証明（`VirCap.v`）を Coq で検査します。
カーネルのコードを変えて生成物が変われば CI が止まり、生成し直すと証明が通らなくなるかどうかで影響が分かります
（例：`Cap.derive` の `rights & mask` を `rights | mask` に変えると `--check` が不一致を報告し、生成し直すと `VirCap.v` の証明が失敗する）。

訳の範囲：ループのない関数、整数の演算と符号なしの比較、`llvm.u*.with.overflow`、alloca と定数の添字のアドレス、引数の構造体の読取り、
戻り値の構造体（`%ret`）への書込み、private な定数、訳す関数どうしの呼び出し。範囲の外（ループ、物理メモリの写像を通る読み書き、
グローバル変数、符号付きの比較など）に当たるとエラーにする。`python3 tools/vir.py --survey` は、カーネルの関数のうち単独で
（呼び出し先なしで）訳せるものの数を数える（現在 398 個中 32 個。残りは呼び出し先を一緒に訳す設定がないもの（231）、
範囲の外の命令（65）、グローバル変数（61）など）。CDT・IPC・スケジューラのように物理メモリの上の構造を書き換える関数の
自動の訳は対象外で、それらは引き続き手で写したモデル（上の表）で証明しています。

信頼の基礎：証明はコンパイラの出力（最適化の前の LLVM IR）についてのもので、`tools/vir.py` の訳（LLVM IR の命令の意味を
N の上の関数に写すこと）と、LLVM の最適化・コード生成は信頼しています。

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
