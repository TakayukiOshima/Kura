# Kura（蔵）— Tsurugi で書いたケイパビリティ型マイクロカーネル

「Kura（Tsurugi実装版）要件定義書」「基本設計書」「詳細設計書」に基づく試作版（v0.1）です。
カーネル・ブートローダ・ユーザ空間のサーバ・結合テストのすべてを Tsurugi で書き、QEMU（UEFI / OVMF）上で起動して結合テストに合格します。

```
UEFI ─▶ boot（Tsurugi の UEFI アプリ：Ed25519 署名検証・KASLR・W^X のページテーブル）
        └▶ kernel（特権モード：ケイパビリティ・IPC・スケジューラ・メモリ管理・割込み転送）
             └▶ root task ─ policy.toml に従って配布・起動・監視・再起動
                  ├ audit（ハッシュ鎖の監査ログ）  ├ fs（読取専用 /srv/www）  ├ net（待受権の管理・ループバック）
                  ├ keys（鍵の代行処理・乱数）     ├ drv（再起動の試験用）    ├ linux（Linux 互換レイヤ＋Linux の実行ファイル）
                  └ ktest（結合テスト）
```

## ビルドと実行

必要なもの：[Tsurugi](https://github.com/TakayukiOshima/tsurugi) のコンパイラ（main。`static`・`asm`・`std = "core"` などカーネル向けの機能は TakayukiOshima/tsurugi#4 で入った）、
clang・ld.lld・lld-link（LLVM 16 以降）、qemu-system-x86_64、OVMF、Python 3 と `cryptography`（署名）。

Tsurugi をこのリポジトリと同じ階層に置いてビルドする（別の場所なら環境変数 `TSR` でコンパイラを指定する）。

```bash
git clone https://github.com/TakayukiOshima/tsurugi ../tsurugi
```

```bash
(cd ../tsurugi && cargo build --release)
```

```bash
python3 tools/kura.py run
```

```bash
python3 tools/kura.py test
```

```bash
python3 tools/kura.py test-unsigned
```

`build` は全パッケージをビルドし、initrd（サーバの ELF・policy.toml・/srv/www）を作り、カーネルと initrd のハッシュに開発用の鍵で
Ed25519 署名した `boot.sig` を付けて `build/esp` に UEFI の起動ディスクを作ります。開発用の鍵は初回に `keys/` に作られ、
公開鍵はブートローダに埋め込まれます（鍵はリポジトリに入れません）。

結合テストでは、Linux の静的な実行ファイル（`tests/linux/hello.c` を clang でビルドしたもの）を Linux 互換レイヤの上で動かし、`LINUX-TEST: done, 0 failure(s)` で終わることも確かめる。
同じ実行ファイルは Linux の上でもそのまま動く（`/srv/www/index.html` を用意して実行する）。

QEMU のコア数は環境変数 `KURA_SMP`（既定 4）で変えられる。`python3 tools/kura.py test-numa` は 4 コア・2 NUMA ノード（各 512 MiB）で起動して T-13 を確かめる。サーバを動かすコアは `policy.toml` の `core` で指定する。

単体テスト：各パッケージのディレクトリで `tsr test`（例：`kernel`、`crypto`、`abi`）。
形式検証：`python3 verify/z3/check.py`、TLA+ は `verify/README.md` を参照。

## 構成

| ディレクトリ | 内容 | 行数（Tsurugi） |
|---|---|---|
| `abi/` | syscall 番号・エラーコード・ラベル・BootInfo・initrd と署名の形式・ELF 読み取り（カーネルとユーザ空間で共有、LR-09） | 480 |
| `kernel/` | カーネル本体（標準ライブラリなし・ヒープなし）。`arch/entry.S` は入口と割込みスタブ | 3,428（うちテスト 250）＋ asm 769 |
| `boot/` | UEFI ブートローダ | 586 |
| `crypto/` | SHA-256・SHA-512・HMAC・Ed25519 検証（カーネルには入れない、SR-09） | 735 |
| `libos/` | ユーザ空間ランタイム（syscall・invocation・IPC バッファ・出力） | 455 |
| `root/` | root task（ポリシーの読込み・サーバの構築・監視・再起動） | 659 |
| `servers/` | audit・fs・net・keys・drv | 413 |
| `compat/linux` | Linux 互換レイヤ（アプリと同じアドレス空間で動き、Linux の syscall を各サーバへの IPC に変換する） | 約 1,300 |
| `tests/ktest` | 結合テスト | 340 |
| `tests/linux` | 互換レイヤの試験用の Linux 実行ファイル（C、libc なし。Linux 上と Kura 上で同じ結果になる） | — |
| `verify/` | Z3 の自動検証、TLA+ の仕様とモデル検査 | — |
| `tools/kura.py` | ビルド・イメージ作成・署名・QEMU 実行・テスト判定 | — |

カーネルの特権コードは約 3,200 行（目標 15,000 行以下）。unsafe は 82 箇所すべてに `// SAFETY:` の根拠があり（`tsr audit`）、
`arch/`・`mm/phys` などハードウェアとアセンブリの境界に閉じ込めています（LR-02）。

## 結合テストの結果（詳細設計書 10.3）

QEMU 8（TCG、KVM なし）・OVMF・`-cpu max`・512 MiB・4 コアで全件合格（1・2・8 コアでも合格。1 コアでは SMP の試験を飛ばす）。

| ID | 内容 | 結果 |
|---|---|---|
| T-01 | 渡されていない CPtr への invocation | 合格（FailedLookup） |
| T-02 | Read 権のみの Endpoint へ Send | 合格（PermissionDenied、カーネルの監査リング → 監査サーバのハッシュ鎖に記録） |
| T-03 | 同じ Frame を RW と RX でマップ | 合格（2 回目 IllegalOperation。W+X の値は存在せず InvalidArgument） |
| T-04 | 子を持つ Untyped の revoke と再 retype | 合格（Delete は RevokeFirst、再 retype した Frame はすべて 0） |
| T-05 | ドライバの強制終了 | 合格（root task が 約 3 ms で再起動、通信再開まで 約 8〜13 ms。NR-01 の 1 秒以内） |
| T-06 | badge 443 で 80 番ポートを待受 | 合格（PermissionDenied、443 は可） |
| T-07 | `../../etc` を含むパス | 合格（PermissionDenied。/srv/www/index.html は読める） |
| T-08 | 予算 1 ms / 周期 10 ms の無限ループ（高優先度） | 合格（他スレッドの起床の遅れは最大 約 1 ms） |
| T-09 | 署名されていない root task で起動 | 合格（ブートローダが REFUSED で停止、`test-unsigned`） |
| T-10 | Call / ReplyRecv の往復 | 合格（20,000 往復が正しい。パッシブサーバへの予算の貸出しと fastpath を通る）。1 往復 約 5〜6.5 万サイクルは TCG のエミュレーションでの値で、PR-01（実機で 1,000 サイクル以下）の判定には使えない |
| T-11 | タイムアウト 10 ms の Recv | 合格（約 10.5 ms で Timeout） |
| T-12 | io_uring を使う nginx | 一部合格（nginx の代わりに、静的ファイルをループバックの HTTP で返す Linux の静的実行ファイル `tests/linux/hello.c` で確認：ファイル・ソケット・epoll・sendfile・io_uring の読取り・clone と futex。対象外の io_uring の操作は -ENOSYS となり監査に記録される） |
| T-13 | 64 コア・2 NUMA ノード | 一部合格（4 コア・2 ノードで `test-numa`：全コアでスレッドが動き、各コアのカーネルデータとサーバのメモリがそのコアのノードにある。コア数は 8 まで確認） |

SMP の試験（FR-10）：

| ID | 内容 | 結果 |
|---|---|---|
| S-1 | 各コアに置いたスレッドが同時に動く | 合格（コアごとに別の APIC ID、ktest は core 0 で計算を続けたまま） |
| S-2 | 別のコアで動いているスレッドを Suspend | 合格（直ちに止まり、Resume で再開） |
| S-3 | 動いているスレッドの SetAffinity | 合格（別のコアへ移り、APIC ID が変わる） |
| S-4 | コアをまたぐ Call / ReplyRecv | 合格（2,000 往復とも正しい） |
| S-5 | 別のコアで読み続けているページの Unmap | 合格（TLB シュートダウンにより直ちに読めなくなる） |
| S-6 | 別のコアで動いている最中のスレッドを Untyped ごと消し、メモリを再利用 | 合格（退避の要求により、解放後のメモリに書き込まれない） |

カーネルの単体テスト（ホスト上）：アドレス解決・retype・Copy/Mint/Revoke/Delete・Call/Reply・タイムアウト・スケジューラと予算・Notification など 10 件が合格。

## 要件の実装状況

○ 実装済み、△ 一部、× 未実装。

| 要件 | 状態 | 内容 |
|---|---|---|
| FR-01 | △ | UEFI から起動し、署名検証済みの root task に全ケイパビリティを渡す。UEFI Secure Boot でのローダ自身の検証と TPM は未対応 |
| FR-02 | ○ | アドレス空間・スレッドの生成・破棄・一時停止。生成には Untyped が必要 |
| FR-03 | ○ | 256 段の優先度付きプリエンプティブ、コアごとの実行キュー（ビットマップで定数時間）、CPU アフィニティの指定（policy.toml の core、TCB の SetAffinity） |
| FR-04 | ○ | SchedContext の予算と周期（スポラディックサーバ、補充エントリ 8 個） |
| FR-05 | ○ | 4 KiB / 2 MiB ページ、ページテーブル操作、Frame の受け渡しによる共有メモリ、ページフォールトの fault_handler への転送 |
| FR-06 | ○ | カーネルは起動後に動的確保をしない（オブジェクトはすべて Untyped から retype）。言語側で `std = "core"` によりヒープを禁止 |
| FR-07 | ○ | 同期 Call/Reply、非同期 Notification。共有リングは Frame の共有で構成できるが、サーバ間の大きなデータは現状 IPC バッファで運ぶ |
| FR-08 | △ | 割込み → Notification の転送（IRQControl / IRQHandler、MSI 用ベクタ 0x30〜0xEF）。実デバイスのドライバはない |
| FR-09 | ○ | TSC デッドライン（なければワンショット）の APIC タイマ、ティックレス、タイムアウト付き IPC |
| FR-10 | ○ | 最大 64 コア（MADT で列挙し、INIT・STARTUP の IPI で起動）。ビッグカーネルロック、コアごとの実行キュー・タイマ・カーネルスタック、再スケジュール・TLB シュートダウン・スレッドの退避の IPI。NUMA：SRAT を読み、各コアのカーネルデータ（スケジューラの状態・コアごとの領域・スタック）をそのコアのノードに置き、Untyped をノードの境界で分けてノード番号付きで渡す。root task はサーバのメモリをそのサーバのコアのノードから取る |
| FR-11 | ○ | シリアルコンソール、カーネルのパニック・例外時のレジスタ出力、デバッグ用 syscall（無効化可） |
| FR-21 | △ | ELF のロード、フォールトの検知と再起動 |
| FR-22 | × | virtio・NVMe ドライバ |
| FR-23 | × | TCP/IP スタック（net サーバは待受権の管理のみ） |
| FR-24 | △ | 改ざん検知付きの読取専用ルート FS（署名済み initrd）。書込み領域・tmpfs はない |
| FR-25 | △ | Linux 互換レイヤ（`compat/linux`）：約 80 の syscall（ファイル・ソケット・epoll・io_uring のサブセット・mmap/brk/mprotect・clone（スレッド）・futex・時刻・乱数など）。対象外の syscall は ENOSYS を返して監査に記録。fork・execve・ptrace は提供しない。要件の約 150 には未達で、対応一覧は nginx の実測で確定する予定（9.3） |
| FR-26 | △ | RDRAND による乱数（鍵管理サーバ）。NTP はない |
| FR-27 | △ | 監査ログの収集のみ |
| SR-01 | ○ | 全資源をケイパビリティでのみ操作。複製・権限縮小・失効（CDT による revoke） |
| SR-02 | ○ | 各サーバは別アドレス空間・別 CSpace。ドライバの異常終了は他に波及しない（T-05） |
| SR-03 | × | IOMMU（IOSpace の MapDMA は IllegalOperation を返す） |
| SR-04 | ○ | W^X（カーネル・ユーザとも、検証項目 map_wx）、SMEP / SMAP、KASLR（カーネルの位置と物理メモリの写像の位置を乱数で決める） |
| SR-05 | × | CET（言語側のコード生成オプションが必要） |
| SR-06 | △ | ユーザへ戻る前の verw（CPU バッファの消去）。KPTI・IBRS は未実装 |
| SR-07 | △ | ローダでカーネルと initrd の SHA-256 と Ed25519 署名・版を検証（T-09）。TPM の計測ブートは未対応 |
| SR-08 | △ | 実行できるのは署名済み initrd のイメージだけ（Execute 権は root task が付ける）。dm-verity 相当のハッシュ木はなく、initrd 全体のハッシュ |
| SR-09 | ○ | カーネルに暗号はなく、`crypto/` をローダとユーザ空間サーバだけが使う |
| SR-10 | △ | retype 時のゼロクリア（T-04）。秘密鍵用の専用領域はない（鍵は鍵管理サーバのメモリ内のみ） |
| SR-11 | ○ | 権限の拒否・付与・失効・フォールトをカーネルが記録し、監査サーバが SHA-256 のハッシュ鎖で追記 |
| SR-12 | △ | Z3 で 12 性質、TLA+ で 2 モデルを検査（`verify/`）。Isabelle/HOL・Coq の証明は未着手 |
| LR-01〜LR-04、LR-06、LR-07 | ○ | Tsurugi に追加・修正した機能で満たす（下記） |
| LR-05 | △ | Cap は Copy を持たない型で、派生は `derive()` だけ。カーネル内の受け渡し用 `dup()` は残る |
| LR-08、LR-10〜LR-12 | × | 非同期ランタイム、AArch64・RISC-V、再現可能ビルドの検証、検証用 IR の出力 |
| NR-01 | ○ | 異常終了から 約 3 ms で再起動（T-05） |
| NR-03 | △ | 単体テスト・QEMU の結合テスト。ファジングと CI はない |

性能要件（PR-01〜PR-10）は、この環境に KVM がなく実機・クラウドで測れないため未評価です。

## 詳細設計書との違い

| 項目 | 設計書 | この実装 | 理由 |
|---|---|---|---|
| Linux の syscall の捕捉 | 互換レイヤが syscall 命令を捕捉する | カーネルはスレッドごとの「外部 ABI」の印（TCB の SetForeignAbi）を見て、その syscall を解釈せずに全引数付きのフォールト（L_FAULT_SYSCALL）として同じアドレス空間の互換レイヤのスレッドへ送り、返信の MR0 を戻り値にする | カーネルに Linux 固有のコードを置かずに捕捉できる |
| ソケットのデータ | 共有リング | ネットワークサーバのループバックのストリーム（各 4 KiB）を IPC バッファで運ぶ | NIC ドライバと TCP/IP スタックができるまでの代わり |
| SMP の同期 | （記載なし） | 他のコアへの TLB の消去・スレッドからの退避の要求は、相手がロック待ちの間にも処理し、要求元はロックを持ったまま完了を待つ | ロックを持ったまま他のコアを待っても行き詰まらない（TLA+ の KuraSmpSync で検査） |
| CDT の下位ビット | prev の bit0 revocable、next の bit0 first_badged | prev・next の下位 5 ビットずつに CDT 上の深さ（10 ビット） | 深さがあれば子孫の範囲が「直後の、深さが大きい並び」で決まり、revoke と検証（cdt_insert_remove）が単純になる。追加メモリなしは同じ |
| 子孫のある Delete | （記載なし） | RevokeFirst を返す | 「最後の参照」の判定を局所的にし、ゾンビ状態を作らない |
| Frame Map の権限 | すべて Write | R は Read、RW は Write、RX は Execute | 読取専用で渡した Frame を受け手がマップできるようにする（基本設計書 5.4） |
| ケイパビリティの転送 | 最大 3 | 1 通に 1 つ | 受信スロットの指定が1つのため |
| NBRecv で相手がいない | 即復帰 | Timeout を返して即復帰 | 戻り値で区別するため |
| 監査イベント | カーネルが発行 | カーネルは 1 ページのリングに書き、監査サーバが読む | カーネルからユーザ空間への IPC を作らない |
| サーバ間のデータ | 共有 Frame（リング） | 小さなデータは IPC バッファ（最大 928 バイト） | 試作版の簡略化 |
| 鍵管理の Sign | 署名 | 鍵ごとの HMAC-SHA256 | 公開鍵署名の実装は今後 |
| fastpath | Call / ReplyRecv | Call のみ（ReplyRecv は通常経路） | 試作版の簡略化 |

## 今後の作業

性能測定に応じたロックの細分化（PR-10）、ノードをまたぐスレッドの移動に合わせたメモリの移動、KPTI と PCID、IOMMU、virtio-net / virtio-blk のドライバと TCP/IP スタック、
TCP/IP スタックと実際の NIC での Linux 互換（nginx の実測による syscall の確定、glibc / musl の動的リンク、シグナルの配送）、TPM の計測ブート、Isabelle/HOL・Coq による証明、ファジングと CI、実機での性能測定。

## 履歴

v0.1 は [TakayukiOshima/tsurugi](https://github.com/TakayukiOshima/tsurugi) の `kura/` で開発し（TakayukiOshima/tsurugi#4）、履歴ごとこのリポジトリに移した。
言語側の変更（Tsurugi の `static`・インラインアセンブリ・アトミック操作・`std = "core"`・`[target]`）は tsurugi リポジトリにある。
