# Kura（蔵）— Tsurugi で書いたケイパビリティ型マイクロカーネル

「Kura（Tsurugi実装版）要件定義書」「基本設計書」「詳細設計書」に基づく試作版（v0.1）です。
カーネル・ブートローダ・ユーザ空間のサーバ・結合テストのすべてを Tsurugi で書き、QEMU（UEFI / OVMF）上で起動して結合テストに合格します。

```
UEFI ─▶ boot（Tsurugi の UEFI アプリ：Ed25519 署名検証・KASLR・W^X のページテーブル）
        └▶ kernel（特権モード：ケイパビリティ・IPC・スケジューラ・メモリ管理・割込み転送）
             └▶ root task ─ policy.toml に従って配布・起動・監視・再起動
                  ├ audit（ハッシュ鎖の監査ログ・/data/audit に永続化）  ├ fs（/srv/www・/srv/etc 読取専用・/data・/tmp 読み書き）  ├ net（TCP/IP スタック・ソケットの権限）
                  ├ blk（/data の暗号化・改ざん検知・ジャーナル）  ├ vblk（virtio-blk／NVMe ドライバ）    ├ vnet（virtio-net／e1000e ドライバ）  ├ vcon（virtio-console）├ keys（鍵の代行処理・乱数）├ drv（再起動の試験用）
                  ├ linux・httpd（Linux 互換レイヤ＋Linux の実行ファイル）      └ ktest（結合テスト）
```

## ビルドと実行

必要なもの：[Tsurugi](https://github.com/TakayukiOshima/tsurugi) のコンパイラ（main。`static`・`asm`・`std = "core"` などカーネル向けの機能は TakayukiOshima/tsurugi#4、再現可能ビルドに要る位置の名前は TakayukiOshima/tsurugi#5 で入った）、
clang・ld.lld・lld-link（LLVM 16 以降）、qemu-system-x86_64、OVMF、swtpm と swtpm-tools（TPM 2.0 のエミュレータと、その製造の道具）、Python 3 と `cryptography`（署名）。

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

```bash
python3 tools/kura.py test-persist
```

```bash
python3 tools/kura.py test-tamper
```

```bash
python3 tools/kura.py test-tpm-seal
```

```bash
python3 tools/kura.py test-rollback
```

```bash
python3 tools/kura.py test-loader-update
```

```bash
python3 tools/kura.py test-nginx
```

```bash
python3 tools/kura.py test-drivers
```

```bash
python3 tools/kura.py test-iommu
```

```bash
KURA_IPC_STRESS=20 python3 tools/kura.py test-ipc-stress
```

```bash
python3 tools/kura.py test-secureboot
```

`build` は全パッケージをビルドし、initrd（サーバの ELF・policy.toml・/srv/www）を作り、カーネルと initrd のハッシュに開発用の鍵で
Ed25519 署名した `boot.sig` を付けて `build/esp` に UEFI の起動ディスクを作ります。開発用の鍵は初回に `keys/` に作られ、
公開鍵はブートローダに埋め込まれます（鍵はリポジトリに入れません）。

UEFI Secure Boot（FR-01）：`build` はブートローダ（`BOOTX64.EFI`）を Secure Boot の db の鍵で Authenticode 署名する（PKCS#7 SignedData、
SHA-256・RSA 2048。`tools/secureboot.py` が Python の `cryptography` だけで作る）。鍵（PK・KEK・db、自己署名の証明書）は初回に `keys/secureboot/` に作られる。
QEMU では Secure Boot 版の OVMF（`OVMF_CODE_4M.secboot.fd`、SMM が要るので `-machine q35,smm=on`）を使い、空の変数ストアに PK・KEK・db を
書いて Secure Boot を有効にしたもの（`build/OVMF_VARS.fd`）で起動する（`KURA_SECUREBOOT=0` で通常の OVMF・Secure Boot なし）。
ブートローダは起動時に `KURA-BOOT: UEFI Secure Boot: enabled` を表示し、状態を BootInfo・ServerInfo の `secure_boot` で渡す（ktest の SB-1）。
`test-secureboot` は、db の鍵で署名したブートローダが動くこと、未署名・署名した後で 1 バイト変えたもの・db にない鍵（KEK）で署名したものを
ファームウェアが拒む（Access Denied）こと、Secure Boot の下でブートローダが署名のない新しいブートローダへの更新を拒むことを確かめる。
Authenticode のハッシュは署名を除いて計算されるので、署名しても PCR 4（TPM の封印）は変わらない。実機では、`keys/secureboot/` の証明書
（`PK.crt`・`KEK.crt`・`db.crt`）をファームウェアの設定画面で登録する（または Setup Mode で書き込む）。

結合テストでは、Linux の静的な実行ファイル（`tests/linux/hello.c` を clang でビルドしたもの）を Linux 互換レイヤの上で動かし、`LINUX-TEST: done, 0 failure(s)` で終わることも確かめる。
hello-linux は fork した子で、musl と glibc で動的リンクした普通の C のプログラム（`tests/linux/dyn.c`。initrd の `bin/`）を execve で起動し、
動的リンカと libc.so（ホストの `/lib/ld-musl-x86_64.so.1`・`/lib64/ld-linux-x86-64.so.2`・`/lib/x86_64-linux-gnu/libc.so.6` を initrd の `lib/`・`lib64/` に入れたもの）が
ファイルサーバの読取専用の `/lib`・`/lib64`・`/bin`（ポリシーの badge の `FS_DIR_SYS`）から読み込まれることも確かめる。
同じ実行ファイルは Linux の上でもそのまま動く（`/srv/www/index.html` を用意して実行する）。

ディスクは `build/disk.img`（64 MiB、virtio-blk）。`test` は毎回空のディスクから始め、最初の起動でブロックサーバが暗号化の形式を作り、
その上にファイルサーバが KuraFS を作る。ディスクの鍵の元になる機械の秘密は `keys/machine.key`（初回に作られ、ESP の `\kura\machine.key` に置かれる。
リポジトリには入れない）。QEMU の終了後、`tools/kura.py` は同じ鍵でディスクの tag とハッシュを検証して復号し、平文がディスクに出ていないことも確かめる。
`test-tamper` は 1 回目の起動の後にホストで暗号文を 1 ビット変え、2 回目の起動でブロックサーバが検知して読ませないことを確かめる。

TPM は swtpm（TPM 2.0 のエミュレータ）を QEMU の `tpm-tis` につなぐ（状態は `build/tpm`。ディスクを作り直すときに TPM も工場出荷の状態に戻す。
`KURA_TPM=0` で外せる）。swtpm が要る（Debian / Ubuntu の `swtpm` パッケージ）。TPM を新しくするときは本物の TPM の製造の工程と同じく、`swtpm_setup`（`swtpm-tools` パッケージ）で EK を作り、製造者の代わりの CA（`swtpm_localca`、根の CA と中間の CA、`build/tpm-ca`。最初に一度だけ作る）が署名した EK の証明書を NV 0x01C00002 に入れる（`swtpm-tools` がなければ EK の証明書なしで動き、その検証を飛ばす）。`test` は PCR 9 をホストでも計算して比べ、ブートローダがイベントログから読んだ自分の PCR 4 の計測値がホストで計算した Authenticode のハッシュと一致することも確かめる。
`test-tpm-seal` は、1 回目に鍵を封印し、2 回目は ESP から鍵のファイルを消しても /data を読めること、3 回目はブートローダを 1 バイト変えると
TPM が鍵を出さない（ESP にファイルがあっても使わない）ことを確かめる。`test-rollback` は、ディスクを 1 回目の起動の後の写しに戻すと
ブロックサーバが検知すること、版 2 のイメージで起動した後は版 1 のイメージをブートローダが拒むことを確かめる。

ブートローダの更新（SR-07 の運用）：封印した鍵は PCR 4（ブートローダの計測値）に結び付いているため、ブートローダを入れ替えるだけでは
/data が読めなくなる。そこで更新は今動いているブートローダが行う。ESP の `\kura\update\` に新しいブートローダ（`BOOTX64.EFI`）と
申込み（`loader.sig`：magic・新しい版・ファイルの SHA-256・Authenticode の SHA-256 に、boot.sig と同じ開発用の鍵で Ed25519 署名したもの）を置いて再起動すると、
ブートローダは (1) 署名と、版が自分より新しいこと（古いブートローダへの差戻しの防止）と、ファイルのハッシュを確かめ、(2) ファームウェアの
イベントログを再生して（ログどおりの再生が今の PCR 4 と一致することを確かめてから）自分の計測値だけを新しいブートローダの Authenticode の
ハッシュに差し替え、新しいブートローダの PCR 4 を予測し、(3) 機械の秘密をもう一方の置き場（NV の A と B を交互に使う）にその値で封印し直し、
(4) `\EFI\BOOT\BOOTX64.EFI` を同じディレクトリの項目のまま書き換えて申込みを消す。新しいブートローダが初めて鍵を取り出すと、前のブートローダのための
置き場を消すので、古いブートローダに戻されても鍵は出ない。

ファームウェアの更新（SR-07 の運用）：封印した鍵は PCR 0（ファームウェア）に結び付いているため、UEFI のファームウェアを更新すると
/data が読めなくなる。新しいファームウェアの PCR 0 は予測できない（ベンダのイメージの計測値の並びによる）ので、BitLocker の「1 回の再起動だけ保護を止める」に
相当する窓を TPM のポリシーで作る。ブートローダは起動のたびに今の PCR 0・2 を `KURA-BOOT: TPM: firmware PCR 0 …, PCR 2 …` と表示する。
その値と外す PCR のマスク（PCR 0 だけ・PCR 2 だけ・両方）に開発用の鍵で Ed25519 署名した申込み（`\kura\fwupd.sig`、magic "KURAFWU1"）を
ESP に置いて再起動すると、ブートローダは (1) 署名と、申込みの PCR 0・2 が今のファームウェアのものであること（更新した後のファームウェアや
別の機械では使えない）を確かめ、(2) 機械の秘密をもう一方の置き場に、PCR 0（と 2）を見ず PCR 4・7・8 は今の値、かつ
**TPM のリセットの回数（ReadClock の resetCount）が次の起動の値のときだけ**満たせるポリシー（PolicyPCR に続けて PolicyCounterTimer）で封印する。
次の起動が新しいファームウェアなら、通常のポリシーでは鍵が出ないので窓のポリシーで取り出し、新しいファームウェアの PCR で
もう一方の置き場に封印し直して窓の置き場を消す。ファームウェアを更新しなかったときは通常どおり鍵が出て、窓の置き場を消す。
窓は次の 1 回の起動にしか使えず、その起動で Kura のブートローダが動かなくても（別の OS を起動した・ブートローダが拒んだ）、その次からは TPM が満たさない。
窓を開いた起動では、ブートローダや dbx の更新は次の起動に回す。
`test-fw-update` は、OVMF の圧縮された FV（LZMA）を展開してファームウェアの版の文字列（`EV_S_CRTM_VERSION`）を変え、圧縮し直したものを
「更新後のファームウェア」として（PCR 0 だけが変わる）、窓を開く → 新しいファームウェアで窓から取り出して封印し直す（ktest・遠隔証明も合格、
署名の壊れた申込みは拒む）→ 通常のポリシーで鍵が出る・古いファームウェアの申込みの使い回しを拒む → 窓を開いて鍵を使わない起動
（ブートローダが署名の検証で止まる）を挟むと、PCR 0 以外が同じでも TPM が鍵を出さない、ことを確かめる。

ベンダの参照値による PCR 0 の予測（窓を開かない更新）：ファームウェアのベンダが新しいファームウェアの PCR 0 の参照値（TCG の
Reference Integrity Manifest に当たるもの。PCR 0 に計測されるイベントの SHA-256 を計測される順に並べたもの）に署名して配れば、
窓は要らない。参照値（`\kura\fwref.sig`、magic "KURAFWR1"：版（SVN）・イベントの数・計測値の並びとベンダの鍵の Ed25519 署名）を ESP に置いて
再起動すると、ブートローダは (1) ベンダの公開鍵（ブートローダに埋め込む `FW_VENDOR_PUBKEY`。開発用には `keys/fw_vendor_ed25519.pem`）で
署名を確かめ、(2) SVN が TPM の記録（NV `0x01804B04`）より古くないこと（脆弱なファームウェアへの巻き戻しを拒む）、(3) 予測した PCR 0
（0 から計測値を順に extend した値）が今のファームウェアのものでないことを確かめ、(4) 機械の秘密をもう一方の置き場に、PCR 0 は予測値・
PCR 2・4・7・8 は今の値の通常のポリシーで封印し、SVN を記録する。新しいファームウェアの最初の起動では通常どおり鍵が出て、古いファームウェアの
置き場を消す（その後でファームウェアを戻しても鍵は出ない）。窓と違い、鍵を出せるのは参照値のファームウェアだけで、どの起動でも PCR 0 を
見ない封印はできない。ブートローダは起動のたびに今のファームウェアの PCR 0 のイベントの計測値を `KURA-BOOT: TPM: firmware PCR 0 events: …`
と表示する（参照値と照らし合わせるため）。参照値と窓の申込みが両方あれば、参照値を先に使い、申込みは次の起動に回す。
`test-fw-ref` は、ベンダの参照機の代わりに更新後のファームウェアを使い捨ての TPM と ESP で起動して計測値を得て（その並びを extend すると
表示された PCR 0 になる）、ベンダの鍵で署名した参照値で窓なしに封印し直す → 新しいファームウェアで通常のポリシーで鍵が出て、
古いファームウェアの置き場を消す → ファームウェアを戻すと鍵が出ない、ことと、開発用の鍵で署名した偽の参照値・TPM の記録より古い SVN の
参照値を拒むことを確かめる。

Secure Boot の失効リスト（dbx）の更新（FR-01 の運用）：`python3 tools/secureboot.py dbx --keys keys/secureboot --efi 失効させる.efi --out dbx.upd`
（または `--hash` で Authenticode の SHA-256）で、KEK の鍵で署名した時刻付きの認証つき変数（EFI_VARIABLE_AUTHENTICATION_2：EFI_TIME と
PKCS#7 SignedData、データは EFI_CERT_SHA256 の EFI_SIGNATURE_LIST）を作り、ESP の `\kura\dbx.upd` に置いて再起動する。ブートローダは、
Secure Boot が有効なこと・中身が SHA-256 のハッシュだけなこと・動いているブートローダ（PCR 4 の計測値）と `\EFI\BOOT\BOOTX64.EFI` の
Authenticode のハッシュを失効させないこと（自分を失効させると起動できなくなる）を確かめ、すでに全部 dbx にあれば何もしない。dbx は
PCR 7 に計測されるため、TPM があれば (1) イベントログを再生した PCR 7 が今の値と一致し、ログの dbx の計測値が今の dbx から計算した
UEFI_VARIABLE_DATA の SHA-256 と一致することを確かめ、(2) 追記後の dbx を予測してその計測値で PCR 7 を予測し、もう一方の置き場に
封印し直してから、(3) SetVariable（追記、NV・BS・RT・時刻付きの認証）で dbx に足す。署名はファームウェアが確かめ、KEK の鍵の署名でなければ
EFI_SECURITY_VIOLATION で拒む（ブートローダは新しい封印を消す）。書いた後で dbx を読み直し、予測と違えば実際の値で封印し直す。
次の起動では新しい置き場から鍵が出て、前の置き場を消す。ブートローダの更新で封印し直した起動では、dbx の更新は次の起動に回す。
`test-dbx` は OVMF の変数ストアを起動をまたいで残し、失効させる前は別の（正しく署名された）ブートローダが動くこと、更新の起動で封印し直して
dbx に足し ktest・遠隔証明が通ること、次の起動で新しい置き場から鍵が出ること、失効させたブートローダをファームウェアが拒む（Access Denied）
こと、KEK でない鍵（db）で署名した更新・自分を失効させる更新・すでに入っている更新を拒む（何もしない）ことを確かめる。

Secure Boot の鍵の運用（FR-01）：dbx と同じ仕組み（`boot/src/sbvar.tsr`）で、ESP の次のファイルを 1 回の起動に 1 つ（`KEK.upd`・`KEK.set`・
`db.upd`・`dbx.upd`・`PK.set` の順。封印し直せる置き場は 1 つなので残りは次の起動）、PCR 7 を予測して封印し直してから SetVariable で書く：
`\kura\KEK.upd`（KEK に X.509 の証明書を追記、PK の署名。`secureboot.py kek`）、`\kura\KEK.set`（KEK を置き換えて古い KEK を外す、
PK の署名、時刻は今の KEK より新しいこと。`secureboot.py kek-set`）、`\kura\db.upd`（db に X.509 の証明書かハッシュを追記、KEK の署名。
`secureboot.py db`）、`\kura\dbx.upd`（ハッシュに加えて X.509 の証明書も失効できる。`secureboot.py dbx --cert`。BOOTX64.EFI の署名に
含まれる証明書は失効させない）、`\kura\PK.set`（PK（プラットフォームの所有者の鍵）を X.509 の証明書 1 つで置き換える、今の PK の署名、
時刻は今の PK より新しいこと。ファームウェアはユーザモードのまま。`secureboot.py pk-set`）。署名の鍵を入れ替えたブートローダへの更新では、ブートローダが db の X.509 の項目のうち新しいブートローダの
署名にそのまま含まれる最初のもの（ファームウェアが試す順）を探し、db にない・ハッシュか証明書が dbx にあるもの（ファームウェアに拒まれて
起動できなくなるもの）は断る。その項目の EV_EFI_VARIABLE_AUTHORITY の計測値でイベントログの PCR 7 を再生し、PCR 4 とあわせて予測して封印し直す。
秘密鍵を手元に置かない署名：`secureboot.py` の `--sign-cmd`（署名する内容を標準入力で渡し、RSA PKCS#1 v1.5・SHA-256 の署名を標準出力で
受け取る。HSM・PKCS#11 の道具など。署名は証明書の公開鍵で確かめてから使う）と `--sign-cert`、ブートローダのビルドでは
`KURA_SB_SIGN_CMD`・`KURA_SB_SIGN_CERT`。新しい鍵は `secureboot.py newkey`。入れ替えの手順は `test-sb-rotate` のとおり：
(0) `pk-set` で PK を新しい鍵に置き換え（古い PK の署名）、(1) `kek-set` で KEK を新しい鍵に置き換え（新しい PK の署名）、(2) 新しい KEK の署名で
新しい db の証明書を足し、(3) 新しい db の鍵で署名したブートローダに更新し、(4) 古い db の証明書を dbx で失効させる。

Microsoft の鍵との共存（shim）：Microsoft の鍵だけを登録した PC（db に Microsoft の UEFI CA）では、Microsoft が署名した shim（Ubuntu の
shim-signed 15.8）を `\EFI\BOOT\BOOTX64.EFI` に、Kura のブートローダを `\EFI\BOOT\grubx64.efi` に置き、Kura の db の証明書を
shim の MokList（Machine Owner Key。`mokutil --import` で登録するもの）に入れる。ファームウェアの db は変えない。ブートローダは署名の前に
`.sbat` 節（shim が二段目に求める SBAT の世代、`secureboot.add_sbat`）を持ち、中身のない節のファイルの位置をヘッダの後ろにする
（shim の PE ローダが位置 0 の節を拒むため）。ブートローダは SHIM_LOCK のプロトコルで shim から起動されたことを知り、自分のファイルを
`grubx64.efi` として更新・dbx の検査に使う（BOOTX64.EFI の shim を書き換えない）。遠隔証明の検証器は、PCR 4 の最後のアプリが Kura の
ブートローダで、その前が shim であることを確かめる。`test-shim` は Ubuntu の `OVMF_VARS_4M.ms.fd`（Microsoft の PK・KEK・db）に MokList を
足した変数ストアで確かめる。

TPM の遠隔証明（SR-07）：ブートローダはファームウェアのイベントログ（TCG2 の crypto agile の形式）を ExitBootServices の前に写し、
その後で最終イベントの表（EFI_TCG2_FINAL_EVENTS_TABLE）に足された記録（ExitBootServices の PCR 5 の記録など）を後ろに足して、
Handoff → カーネル（読取専用の Frame）→ root task → TPM サーバ（`TCGLOG_VA` に読取専用でマップ）へ渡す。TPM サーバは
EK（TCG の EK プロファイルの RSA 2048 のテンプレート、保証階層の主鍵）と AK（ECC P-256 の制限付き署名鍵、保証階層の主鍵なので TPM ごとに決まる）を作り、
イベントログの読出し（`TPM_EVENT_LOG`）・nonce を入れた Quote（`TPM_QUOTE`、AK の ECDSA 署名）・公開部分（`TPM_PUBLIC`）・
ActivateCredential（`TPM_ACTIVATE`、EK の PolicySecret のセッション）・製造者が NV に入れた EK の証明書（`TPM_EK_CERT`）を、遠隔証明の権限（`TPM_BADGE_ATTEST`）を持つ相手にだけ提供する。
証明のエージェント（`servers/attest`）は TCP の 7700 番で検証者の要求（公開部分・ログ・Quote・ActivateCredential・EK の証明書・判定の通知）を取り次ぐ。
ホストの検証者（`tools/attest.py`、`tools/kura.py` は TPM を使う起動のたびにホストの 17700 番の転送で実行し `ATTEST-CHECK` を出す）は、
(0) EK が本物の TPM のものであること（`--ek-ca` で信頼する製造者の CA を渡したとき。`tools/kura.py` は `build/tpm-ca` の CA を渡す）：EK の証明書が信頼する CA まで署名でたどれ（発行者名・署名・期間・CA の基本制約と keyCertSign を 1 段ずつ確かめる。EK の証明書は SAN が critical で DNS 名を持たないため TLS 向けの検証は使わない）、証明書の公開鍵が TPM の EK と同じで、TCG の EK 証明書の用途（EKU 2.23.133.8.1）と SAN の TPM の製造者・型番・版を持つこと、製造者の CA の名前で別の鍵が署名した偽の証明書はたどれないこと、
(1) EK に宛てて AK の名前で MakeCredential した資格情報をエージェントが開けること（AK が EK と同じ TPM にある。別の名前の資格情報は開けない：この検査は EK の完全性の検査の失敗として TPM の辞書攻撃の失敗回数を増やすので、TPM を新しくした後の最初の起動でだけ行う）、
(2) Quote の署名が AK で正しく、毎回の乱数の nonce が入り、署名者が AK（qualified name）で PCR 0〜9 を対象とすること、改ざんした Quote は通らないこと、
(3) イベントログを再生した PCR の SHA-256 が Quote の pcrDigest と一致すること（カーネルの計測を書き換えたログは一致しない）、
(4) PCR 9 のカーネル・initrd・署名ファイル、PCR 4 のブートローダが ESP のファイルから計算した値と一致し、PCR 8 にブートローダの終わり、
PCR 7 に Secure Boot の状態があることを確かめる。どの製造者の CA を信頼するか（本物の TPM なら各製造者が公開する根の CA・中間の CA）は検証者の運用の判断。

TPM の所有者とロックアウトの認可は、初回の起動でブートローダが機械の秘密から導いた値（HMAC-SHA256）に設定する。封印した鍵の置き場・版の記録・
ディスクのカウンタを作る・消す・書く（鍵の置き場と版の記録）のは所有者の認可が要り、機械の秘密を取り出せたブートローダだけができる
（以前は所有者の認可が空で、別のブートローダや OS が NV を消して作り直せた：版の記録を戻す・鍵を消すことができた）。
鍵の置き場の書込みが所有者の認可なので、まだ満たせない PCR 4 の予測値で封印できる（読むのは PolicyPCR）。
`test-loader-update` は ESP を本物の FAT16 のイメージにして（QEMU の `fat:rw:` はゲストの書込みを確実には反映しないため、`tools/kura.py` が
作って読む）4 回起動する：初回の封印と認可の設定、版 2 への更新（封印し直しと入れ替え）、版 2 が ESP の鍵なしで /data を読み、前の置き場を消し、
署名済みの版 1 への差戻しを拒むこと、版 1 に戻すと TPM が鍵を出さず、署名の壊れた申込みも拒むこと。
QEMU の終了後に `tools/kura.py` がディスクの中身をホストで読み、ゲストが書いたファイル（`/data/linux.txt`・MAP_SHARED のマップだけで書いた `/data/mmap.txt`・`/data/ktest.bin`・二重間接ブロックを使う 3 GiB の穴あきファイル `/data/large.bin`）と
ブロックのビットマップの整合（使用中のブロックがビットマップで使用中、二重使用も漏れもない）を確かめる（`DISK-CHECK: PASS`）。`test-persist` は同じディスクで 2 回起動し、1 回目に書いたファイルを 2 回目に読み返す。
`run` はディスクを残す。

`test-nginx` は本物の nginx 1.24.0 を動かす（T-12）。Ubuntu のアーカイブから上流の配布物（`nginx_1.24.0.orig.tar.gz`、nginx.org のものと同じ）を取り、
SHA-256 を確かめてから musl-gcc で静的リンクする（`musl-tools` パッケージが要る。PCRE・zlib を使う rewrite と gzip は外す。結果は `build/nginx-linux-<設定のハッシュ>` に残し、次からは使い回す）。
nginx は `httpd` サーバ（`linux.elf`）の中で `httpd-linux` の代わりに動き、`daemon off; master_process on; worker_processes 2;` の master と 2 つの worker で動く
（master が fork で worker を作り、socketpair のチャネルで SCM_RIGHTS により他の worker のチャネルを渡し、worker が epoll と sendfile で要求を処理する）。
設定は署名済み initrd の `etc/`（`rootfs/etc/nginx.conf`、ファイルサーバの `/srv/etc`、公開しない）にあり、ポリシーで渡すのは 80 番の待受権と
`/srv/www`・`/srv/etc` の読取・`/data` の読み書き（アクセスログ・pid・一時ファイル。badge 0x3007）だけ。ホストから index.html・256 KiB のファイル・
同時 4 本・404・1 本の接続での 3 回の要求（keep-alive）・範囲の要求（206）を確かめ、ktest が `/data/nginx-access.log` に `GET /quit` が現れたのを見て
Linux 互換レイヤに SIGTERM を頼み（`LINUX_SIGNAL`、master に届く）、master がチャネルで worker を止めて wait4 で回収し、終了コード 0 で終わることを確かめる（`T-12-NGINX`）。
アクセスログの行の先頭は要求を処理したプロセスの pid（`log_format kura '$pid ...'`）で、ホストは起動した worker が 2 つあり、要求を処理したのが worker だけであることを確かめる。

ネットワークは QEMU のユーザネットワーク（10.0.2.0/24）と virtio-net（`disable-legacy=on,iommu_platform=on`）、IOMMU は QEMU の `intel-iommu`（VT-d）で、ホストの 127.0.0.1:18080（環境変数 `KURA_HTTP_PORT`）を
ゲストの 80 番へ転送する。結合テストでは Linux の HTTP サーバ（`tests/linux/httpd.c`）が 80 番で待ち、`tools/kura.py` がホストから
`index.html`・256 KiB の `big.bin`・4 本の同時要求・存在しないファイルを要求して内容を確かめる（`HOST-HTTP: PASS`）。
ポリシーの、デバイスに関わるキー：`pci = "1af4:1041"`（そのサーバに PCI デバイスを渡す）、`dma_kib`（DMA 用メモリ。IOMMU があれば root task がそのデバイス専用の IOSpace にマップし、デバイスから見たアドレス（IOVA）を ServerInfo で渡す）、`irq_vectors = 2`（2 つ目の割込みのベクタを次のコアへ向けて `S_IRQ2` に渡す。NIC の 2 つ目の受信キュー、RSS）、
caps の `kind = "notification"`（相手のサーバの Notification への signal 権、badge 付き）と `kind = "shared"`（相手のサーバの DMA 用メモリを自分の空間にもマップする）。

ポリシーの、再起動に関わるキー（FR-21）：
- `restart = "always"`：異常終了（フォールト）したら root task が再起動する。
- `watchdog_ms`：ウォッチドッグ。実行可能（計算中）なまま syscall を一度もせずにこの時間が過ぎたら、止まった（無限ループ）とみなして再起動する。
  - root task は TCB の読取権で、カーネルが数える syscall の回数と状態を読む（`L_TCB_READ_STATE`）。見る間隔は最小の時間の 1/4。
  - 受信・Call の返事・通知を待つ間は止まっているとみなさない。ネットワークの応答を待つ NTP や証明のエージェントでも誤って止めない。
  - 試験用のドライバは 300 ms、他の常駐サーバは 10 秒。アプリ（linux・httpd）と ktest は見ない。
- `restart_with = "drv"`：頼るサーバ（カンマ区切り、ポリシーで前に書いたものだけ）が再起動したら、続けて再起動する。後ろから止め、依存順に起動し直す。
- `state_kib`：再起動をまたいで残す状態のページ（最大 64 KiB）。root task が持ち続け、再起動のたびに同じページを `STATE_VA` にマップする。
  - 再起動の回数と直前の理由（異常終了・ウォッチドッグ・連鎖）は ServerInfo で渡す。

ゲストからの外向きの試験の相手として、`tools/kura.py` はホストの 17007 番（TCP）・17008 番（UDP）でエコーサーバを動かす。

QEMU のコア数は環境変数 `KURA_SMP`（既定 4）で変えられる。`python3 tools/kura.py test-numa` は 4 コア・2 NUMA ノード（各 512 MiB）で起動して T-13 を確かめる。サーバを動かすコアは `policy.toml` の `core` で指定する。
ポリシーの `numa_mib`（Linux 互換レイヤ）：ノードが 2 つ以上なら、root task が各ノードから `numa_mib` MiB の Untyped を取って持ち続け、起動のたびに半分ずつの子 2 つをサーバの CNode の末尾に渡す（ServerInfo の `node_untyped`・`node_untyped2`。コアのノードと物理メモリの範囲も `core_node`・`node_range` で渡す）。
互換レイヤはプロセスの新しいページをそのスレッドが動くコアのノードから取り、`sched_setaffinity` でプロセスが別のノードのコアへ移ると、プロセスの私的なページ（他のプロセス・ページキャッシュ・MAP_SHARED と共有していないもの）を新しいノードの Frame に写して同じ場所・同じ権限でマップし直す。
`move_pages`（ページのノードの問合せと 1 ページずつの移動）と `getcpu`（コアとノード）も扱う。互換レイヤ自身のメモリとページテーブルは動かさない。

単体テスト：各パッケージのディレクトリで `tsr test`（例：`kernel`、`crypto`、`abi`）。
形式検証：`python3 verify/z3/check.py`、Coq の証明は `verify/coq/check.sh`（`coqc` が要る）、コンパイラの出力からの検証用 IR は `python3 tools/vir.py`（LR-12）、TLA+ は `verify/README.md` を参照。

### AArch64・RISC-V への移植（LR-10）

`python3 tools/kura.py test-port [aarch64|riscv64]` は移植版のカーネル（`kernel/port/<機械>`）・libos（`libos/port/<機械>`）・
結合テスト（`tests/ptest`）をビルドし、ptest を root task にした initrd を QEMU の virt（1 コア、512 MiB）の決まった物理アドレス
（`-device loader`）に置いて起動する。AArch64 は EL2 から EL1 へ下り、TTBR1 に物理メモリを写す（GICv2・物理タイマ・PL011・PL031・PSCI）。
RISC-V は OpenSBI から S モードで入り、Sv48 の上半分に物理メモリを写す（SBI のタイマと電源断・16550・goldfish RTC）。

| 試験 | 内容 | AArch64 | RISC-V |
|---|---|---|---|
| P-1 | 共通の boot.tsr が作った BootInfo で root task が動く | 合格 | 合格 |
| P-2 | 別スレッドとの Call / ReplyRecv 2,000 往復（メッセージレジスタが壊れない） | 合格（TCG で 約 66 µs/往復） | 合格（TCG で 約 79 µs/往復） |
| P-3 | Notification の badge（1 と 4 の OR） | 合格 | 合格 |
| P-4 | タイムアウト 30 ms の Recv | 合格（Timeout） | 合格（Timeout） |
| P-5 | タイマ割込みによる無限ループのスレッドの横取り | 合格 | 合格 |
| P-6 | フォールト：未マップの読取り・読取専用への書込み（x86-64 と同じエラーコード）・未定義命令・浮動小数点 | 合格 | 合格 |
| P-7〜P-9 | 同じ Frame の二重マップ（IllegalOperation）・revoke・2 MiB のページ | 合格 | 合格 |
| P-10 | 機械の RTC からの壁時計 | 合格 | 合格 |

カーネルは root task の表のユーザの半分にカーネルのページがないことを起動時に確かめる（`user page tables: check OK: 0`）。

## CI とファジング（NR-03）

`tools/ci.sh` が CI の中身で、GitHub Actions（`.github/workflows/ci.yml`）でも手元でも同じものを動かす。

```bash
tools/ci.sh unit
```

```bash
tools/ci.sh integration
```

```bash
tools/ci.sh fuzz
```

- `unit`：カーネル・ABI・暗号・libos（非同期ランタイム）の単体テスト（`tsr test`）、カーネルに間接分岐（`call *`・`jmp *`）が 1 つもないことの検査（`python3 tools/kura.py check-indirect`、Spectre v2）、ケイパビリティを複製する操作がカーネルにないことの検査（`python3 tools/kura.py check-cap`、LR-05）、コンパイラの出力から作り直した検証用 IR がリポジトリの生成物と一致することの検査（`python3 tools/vir.py --check`、LR-12）、Coq の証明の検査（`verify/coq/check.sh`、SR-12：すべての証明が通り、主な定理が公理に頼っていないこと）と、全パッケージの `tsr audit`（`unsafe` に `// SAFETY:` のないものがあれば不合格）。
  単体テストには乱数による 3 つのファジングを含む：ケイパビリティの操作（retype・copy・mint・move・revoke・delete を 20,000 回、毎回 CDT の整合を検査、`kernel/src/tests.tsr`）、
  initrd の解析と ELF の解析（壊した入力 20,000 個ずつ、返す範囲がイメージの中に収まること、`abi/src/{boot,elf}.tsr`）。
- `integration`：`test`・`test-numa`（3 回）・`test-persist`・`test-tamper`・`test-unsigned`・`test-tpm-seal`・`test-rollback`・`test-loader-update`・`test-nginx`・`test-drivers`・`test-iommu`・1 コアの `test-ipc-stress`（6 回）・1 コアと 2 コアの `test`・AArch64 と RISC-V の `test-port`（LR-10）。
- `fuzz`（`python3 tools/kura.py test-fuzz`）：QEMU の中でのファジング。ktest の代わりにファジング用のサーバ（`tests/fuzz`）を、hello-linux の代わりに `tests/linux/fuzz.c` を入れて起動する。
  - カーネル・IPC・サーバ：毎回、使い捨ての砂場（CNode・Untyped・各種オブジェクト・実際のファイル・ネットワーク・鍵・監査サーバへの送信権）を作り、
    被験スレッドに乱数の syscall（番号・ケイパビリティのアドレス・タグ・メッセージ・IPC バッファの中身）を呼ばせる。40 回の後、
    カーネルが落ちず、被験スレッドの例外が知らない syscall 番号の通知だけで、どのサーバも再起動せず、ファイルサーバが答え続けることを確かめる。
    タイムアウトのない待ち（相手のいない Endpoint への Send など）で止まったら同じ砂場で始め直し、各回の後に砂場を revoke で丸ごと消す。
  - Linux 互換レイヤ：互換レイヤが扱う syscall を乱数の引数（正しい・壊れたポインタ、記述子、フラグ、長さ）で 20,000 回呼び、互換レイヤが落ちないことを確かめる。
  - カバレッジに導かれたファジング（`python3 tools/covfuzz.py ci`、被験物ごとに `KURA_COVFUZZ_SECS` 秒、既定 60、毎日の定期実行では 600）：
    ネットワークのパケットの形式（ネットワークサーバ）、ディスクの形式（ファイルサーバの KuraFS）、ブロックサーバのジャーナルと電源断、
    カーネルの IPC とケイパビリティの操作、Linux 互換レイヤの syscall を、ホストの上で 1 秒に数十〜数千回試す。下を参照。

### カバレッジに導かれたファジング（パケット・ディスク・ジャーナル・カーネル・Linux 互換）

被験物はサーバの本物のプログラムで、QEMU の中で動くものと同じソースを同じ最適化（`tsr build --release`）で LLVM IR にしたもの。
`tools/covfuzz.py` が IR の中の inline asm（`syscall`・`rdtsc`・`cpuid`）だけをホストの関数の呼出しに置き換え、
clang の `-fsanitize-coverage=trace-pc-guard,trace-cmp,pc-table` で辺のカバレッジと比較の値を取れるようにし、`tools/fuzz/kfuzz.c` とつなぐ。
定数と `ServerInfo` の構造体は `abi`・`libos` のソースから C のヘッダに写すので、ABI が変わっても手で合わせる必要はない。

- `kfuzz.c` がカーネルの代わりに IPC を再現する：サーバの Recv には入力から作った要求（ドライバの受信・クライアントの操作・時間の経過）を順に返し、
  サーバが出す Call（ブロックデバイスへの読み書きなど）に答え、時刻は仮想の時計（同じ入力なら毎回同じ動き）。サーバの固定の仮想アドレス
  （情報ページ・IPC バッファ・共有メモリ・共有リング）は同じ位置に mmap する。
- 起動の手順を終えたところで fork して写しを取り、入力ごとに子で続きを動かす。新しい辺（AFL と同じ回数の区分）に届いた入力をコーパスに足し、
  変異（ビット・バイト・境界値・削除・複製・継ぎ合わせ）と、比較の相手の値への置換え（チェックサムやシーケンス番号、魔法の値を越えるため）を使う。
- 被験物は機械の再起動（`kf_reboot`）を求められる：子を終え、同じ写しから起動し直して入力の続きを渡す（被験物の共有の状態、例えばディスクは残る）。
- カーネル（`kernel`）は試験のビルド（`tsr test --release`）の IR を使う。入口は `kernel/tests/kfuzz.tsr` の `kfuzz_entry` で、
  静的な領域を物理メモリに見立て、入力の 20 バイトごとにスレッドを選んでレジスタを作り、本物の syscall の入口（`kura_syscall`）を呼ぶ。
  特権命令（cr3・MSR・invlpg など）は何もしない関数に置き換える。1 回ごとに CDT・オブジェクトの重なり・待ち行列・スレッドの状態・参照先が生きていることを
  確かめ、破れれば assert で止まる。
- 子がパニック（`ud2`）・整数の桁あふれの検査・範囲外の参照で落ちれば不具合、200 万回を越える syscall か 1 秒（10 秒で確かめ直す）を越えれば止まったとみなし、
  入力を `target/covfuzz/<名前>/crashes` に保存する。`python3 tools/covfuzz.py repro <名前> <入力>` でサーバの出力と要求・返事の列を見て直す。

| 被験物 | 入力 | 種（`tests/corpus/`） |
| --- | --- | --- |
| `net`（`tools/fuzz/target_net.c`） | Ethernet のフレーム（IPv4・IPv6・TCP・UDP・ICMP のチェックサムは書き直す。TCP の ACK をサーバの送ったシーケンス番号に合わせる指定もある）、アプリのソケット操作、ドライバの送信の取り出し、共有リングへの書込み、時間の経過 | ARP・ICMP エコー・TCP の接続とデータ・共有リング・SACK・UDP・IPv4 と IPv6 の断片・ルータ広告・近隣要請・DHCP の応答・ループバック、15 個 |
| `fs`（`tools/fuzz/target_fs.c`） | ディスクの書換え（マウントの前の分は先に当てる）、I/O の失敗、ディスクの大きさ、クライアントの要求（`/data` のパス） | 正しい KuraFS の像（ファイル・ディレクトリ・間接ブロック）への読み書き・作成・改名・削除、二重間接ブロックを使う 3 GiB の位置への書込みと切り詰め、壊した像、シンボリックリンク（輪を含む）・chmod・chown・/tmp、18 個 |
| `blk`（`tools/fuzz/target_blk.c`） | ブロックの読み書き・トランザクション・フラッシュ、電源断（k 回目の書込みの後、フラッシュしていない書込みを入力の印で失う）と再起動、I/O の失敗、暗号文の改ざん、ディスクの写しと巻き戻し、TPM の有無。手元のモデルで、読めた内容が最後に書いた版（再起動の後は永続化した版か、それより新しい候補）か、トランザクションが全部か無しか、改ざんや巻き戻しのないときに失敗も完全性のエラーもないかを確かめる | 読み書き・コミット・コミットの各段階での電源断・キャッシュの喪失・大きなトランザクション・I/O の失敗・改ざん（データ・ヘッダ・ジャーナル）・巻き戻し（TPM あり・なし）、17 個 |
| `kernel`（`tools/fuzz/target_kernel.c`、`kernel/tests/kfuzz.tsr`） | 20 バイトの記録：スレッド、syscall の番号、cptr、label、長さ、追加のケイパビリティ、MR0〜3、Reply、期限、IPC バッファの語。時間の経過 | retype・copy/mint/move・revoke/delete・Call と Reply・Send・Notification・期限・suspend/resume・SchedContext・ケイパビリティの受渡し・待っているスレッドの削除・Untyped の revoke・Reply の使い回し、13 個 |
| `linux`（`tools/fuzz/target_linux.c`） | アプリの syscall（引数は値・スタックの作業領域・mmap の領域・ELF のデータへのポインタ・境界値）、アプリのメモリへの書込み、時間の経過、例外、ファイル・ネットワーク・鍵のサーバの返事（エラー・値）、シグナルと状態の問い合わせ。カーネルは target_linux.c が真似る（Frame のマップは同じ仮想アドレスへの mmap、スレッドの数とレジスタ、initrd の小さな静的 ELF） | コンソール・ファイル・ディレクトリ・サーバのエラー・mmap/brk/mprotect・TCP・UDP（IPv6）・パイプと poll・epoll と eventfd・シグナル・例外・スレッドと futex・時刻・その他・io_uring・終了、16 個 |

```bash
python3 tools/covfuzz.py run net 600
```

被験物の名前は `net`・`fs`・`blk`・`kernel`・`linux`。

```bash
python3 tools/covfuzz.py cover net
```

`cover` は種と溜めたコーパスで届いた辺の割合をモジュールごとに出し、一度も届かない関数を挙げる（種を足す手がかり）。

CI は push（main）・プルリクエスト・毎日の定期実行（ファジングを 3 回、カバレッジに導かれたファジングは 10 分ずつ）で動く。Tsurugi のコンパイラは非公開のリポジトリにあるため、
読み取り権限のあるトークンをリポジトリのシークレット `TSURUGI_TOKEN` に置く必要がある（ないと最初の手順で止まる）。

ファジングで見つけて直したもの：initrd の項目数が壊れているとブートローダが最大 2^32 回まわる（項目数を大きさで抑えた）、
Linux 互換レイヤの時刻の計算（nanosleep・poll・select・futex・setitimer・alarm）の掛け算の桁あふれ、mmap・munmap・mprotect・epoll_wait の長さの桁あふれ
（どれもアプリの値で互換レイヤが落ちた）。
カバレッジに導かれたファジングで見つけて直したもの（どれも壊れたディスクでファイルサーバが落ちるか止まる）：ディレクトリの項目の名前の長さが 56 を超えると
ReadDir が範囲外を切り出してパニックする（読んだ分に切り詰めた）、inode の大きさが壊れていると（例えば 2^48）ディレクトリの走査が終わらない（ディレクトリの大きさの上限 `MAX_DIR` で抑えた。二重間接ブロックでファイルの上限が 約 4 GiB になった後、種別の欄が壊れたディレクトリを 約 4 GiB 分走査して止まったので、走査は種別によらず `MAX_DIR` まで）、
inode のブロック番号が管理領域やディスクの外を指していると、読めないブロックを何百万回も読みに行き、書込みではスーパーブロックや inode 表を上書きする
（データ領域の外の番号は穴とみなした）、スーパーブロックの各領域の位置をそのまま信じる（mkfs の作る形と合わなければマウントしない）。合わせて、ファイルサーバとネットワークサーバに 1 クライアントあたりの上限（ハンドル・ソケット 16 個）を入れ、
1 つのクライアントが表を使い切って他を締め出すことを防いだ。サーバのパニックはソースの位置も出す。

ブロックサーバ・カーネル・Linux 互換レイヤの被験物で見つけて直したもの：

- ブロックサーバ：ジャーナルを当てた後、ジャーナルを消したヘッダを書いてフラッシュしていなかった。電源断でディスクのキャッシュが落ちると、
  古いジャーナルがヘッダと食い違い、ディスクがマウントできなくなった（ヘッダの書込みの後もフラッシュする）。
  コミットの途中で書込みが失敗すると、トランザクションが半端なまま次へ進んだ（コミットを「ジャーナルが永続化していない」「当てる途中」の状態で持ち、
  次のコミットや読み取りの前にやり直す。当てる途中の読み取りはジャーナルの内容を返す）。
  ディスクのヘッダが壊れているとき（改ざん・別の大きさ）、黙って初期化して中身を捨てていた（全部ゼロのときだけ初期化し、それ以外は完全性のエラーで止まる）。
- カーネル：返信していない Reply で受信し直す（または別のスレッドがその Reply で受信する）と、Reply の呼出し元が次の Call で上書きされ、
  前の呼出し元は戻れないまま止まり、そのスレッドを削除すると後の呼出しの返信待ちと貸していた SchedContext が壊れた
  （前の呼出しを取り消して呼出し元を IllegalOperation で再開し、Reply は 1 つの受信側にだけ結び付ける）。
- Linux 互換レイヤ：rt_sigreturn の枠でスタックポインタを 0 にしてからシグナルを受けると、シグナルの枠の位置の計算が桁あふれして互換レイヤが落ちた
  （置けなければ SIGSEGV で終わる）。sendfile の送り先が TCP の接続でないと、その fd の番号をネットワークサーバのソケットとして送り、
  同じアプリの別のソケットへ流れうった（EINVAL）。getrandom が鍵管理サーバの返事の長さを信じ、0 なら回り続け、大きすぎれば検査した範囲の外へ書いた。
  mprotect が境界にそろっていないアドレスを受け付けた（EINVAL）。pread64・pwrite64・preadv・pwritev の位置が 2^63 以上だと、位置に読み書きした長さを足すところで
  桁あふれして互換レイヤが落ちた（負の位置は EINVAL）。

## 再現可能ビルドの検証（LR-11）

同じソースからは、誰がどこでビルドしても 1 バイトも違わない起動イメージ（ブートローダ・カーネル・initrd・署名ファイル）ができる。
配布されたイメージが公開されたソースから作られたものか、署名の鍵を持たない第三者でも確かめられる。

```bash
python3 tools/kura.py repro
```

`repro` は手元でビルドしたうえで、git が追跡しているファイルだけを別の 2 か所（深さの違うパス）に写し、時刻帯・言語・umask・`SOURCE_DATE_EPOCH`・`TMPDIR` を変えてビルドし直し、3 つのイメージを比べる（CI の `unit` で毎回動く）。
`boot.sig` は署名される部分（版と、カーネル・initrd の SHA-256）を比べ、署名を公開鍵で検証する（Ed25519 の署名は決定的なので、同じ鍵なら署名も一致する）。
1 バイト変えたカーネルを違うと判定することも確かめる。違えば、どのファイルの何バイト目か、initrd ならどのプログラムかを出す。

```bash
python3 tools/kura.py verify-image /path/to/esp
```

`verify-image` は配布された ESP（`EFI/BOOT/BOOTX64.EFI` と `kura/`）を、このソースからきれいな場所でビルドし直したものと比べ、イメージから予測される PCR 9 も出す
（ブートローダはカーネル・initrd・署名ファイルの SHA-256 を PCR 9 に記録するので、動いている機械の TPM の値と照らせる）。
ビルドのたびに `build/SHA256SUMS` に、起動イメージの各ファイルと initrd の中の各プログラムの SHA-256 を書く。

ビルドの結果がビルドした場所に依存していた原因は、コンパイラがパニックの位置にソースの絶対パスを埋め込んでいたことで、
Tsurugi 側で `<パッケージ名>/src/main.tsr:行:列` の形にした（TakayukiOshima/tsurugi#5）。
ブートローダの PE は `/Brepro`（時刻を埋め込まない）、Linux 互換レイヤの試験用プログラムは `--build-id=none` でリンクする。
比べるのは同じ版のコンパイラ・リンカ（Tsurugi・LLVM・clang）でビルドしたもの同士で、ツールの版が違えば結果も変わりうる（ツールの版の固定は対象外）。
`test-nginx` の nginx（ホストのツールでビルドする）は既定のイメージに入らないので比べない。

## 構成

| ディレクトリ | 内容 | 行数（Tsurugi） |
|---|---|---|
| `abi/` | syscall 番号・エラーコード・ラベル・BootInfo・initrd と署名の形式・ELF 読み取り・TPM 2.0 のコマンドの組立て `abi/src/tpm.tsr`・共有リングの形式（カーネルとユーザ空間で共有、LR-09） | 856 |
| `kernel/` | カーネル本体（標準ライブラリなし・ヒープなし）。`arch/entry.S` は入口と割込みスタブ | 5,278（うちテスト 233）＋ asm 902 |
| `boot/` | UEFI ブートローダ（TCG2 による計測ブート・鍵の封印・版の記録 `boot/src/tpm.tsr`） | 907 |
| `crypto/` | SHA-256・SHA-512・HMAC・Ed25519 の署名と検証（カーネルには入れない、SR-09） | 735 |
| `libos/` | ユーザ空間ランタイム（syscall・invocation・IPC バッファ・出力・virtio の PCI デバイスと virtqueue・ネットワークサーバとの共有リング `libos/src/netring.tsr`・非同期ランタイム `libos/src/task.tsr`（LR-08）） | 881 |
| `root/` | root task（ポリシーの読込み・サーバの構築・監視・再起動・PCI デバイスの割当て `root/src/dev.tsr`・アプリとネットワークサーバの共有リングの割当て・割込みの再マップの項目の作成・NUMA のノードごとの Untyped） | 1,450 |
| `servers/net` | TCP/IP スタック：Ethernet・ARP・IPv4・IPv6（近隣探索・SLAAC・重複アドレス検出）・ICMP・ICMPv6・UDP・TCP（ウィンドウスケール・タイムスタンプ・SACK・NewReno・RFC 6298 の再送タイマ）・IP の断片化と組立て・DHCP と DHCPv6 のクライアント、ソケットの権限検査、ループバック、アプリとの共有リング（ソケットの送受信バッファ） | 4,360 |
| `servers/vnet` | virtio-net ドライバ（virtio 1.0 の PCI、MSI-X、VIRTIO_F_ACCESS_PLATFORM、DMA 用メモリの共有でゼロコピー） | 145 |
| `servers/vblk` | virtio-blk ドライバ（読み・書き・Flush、ファイルサーバとは DMA 用メモリの共有でデータを受け渡す） | 108 |
| `servers/nvme` | NVMe ドライバ（virtio-blk と同じ ABI。管理キューと I/O キュー 1 組、Identify、PRP リスト、Flush、MSI-X） | 206 |
| `servers/e1000e` | Intel 82574L（e1000e）ドライバ（virtio-net と同じ ABI。拡張形式の受信の記述子、RSS（受信キュー 2 つ・Toeplitz のハッシュの照合）、MSI-X と IVAR、T-05・SR-03 の試験用の操作も同じ） | 441 |
| `servers/vcon` | virtio-console ドライバ（ポート 0 の受信・送信のキュー、CON_WRITE・CON_READ・CON_STATUS。デバイスがなければ FailedLookup） | 142 |
| `servers/fs` | ファイルサーバ：/srv/www と /srv/etc、Linux の /lib・/lib64・/bin（署名済み initrd、読取専用）と /data（KuraFS：スーパーブロック・ビットマップ・inode・ディレクトリ、操作ごとにブロックサーバのトランザクション。ハードリンクと、badge の uid・gid による利用者の区別） | 1,088 |
| `servers/blk` | ブロックサーバ：ブロックごとの ChaCha20 と HMAC-SHA256、メタデータのハッシュの一覧と HMAC 付きのヘッダ、ジャーナル（コミットの記録・起動時の書き直し） | 662 |
| `servers/tpm` | TPM サーバ：TIS のドライバ、PCR の読取り、/data の単調カウンタ、封印した鍵が閉じていることの確認、遠隔証明（EK・AK、Quote、ActivateCredential、イベントログ、EK の証明書） | 498 |
| `servers/attest` | 証明のエージェント：TCP 7700 番で遠隔の検証者の要求を TPM サーバに取り次ぐ（秘密は持たない、SR-07） | 212 |
| `servers/ntp` | NTP サーバ：SNTP のクライアント（問い合わせごとの nonce、最小遅延の測定、大きな差の拒否）、`/srv/etc/ntp.conf` の読込み、カーネルの実時間の時計を合わせる唯一のサーバ（FR-26） | 412（うちテスト 41） |
| `servers/` の他 | audit・keys・drv | 208 |
| `compat/linux` | Linux 互換レイヤ（アプリと同じアドレス空間で動き、Linux の syscall を各サーバへの IPC に変換する。シグナル・パイプ・UDP・AF_INET6 を含む。TCP のソケットはネットワークサーバとの共有リングで運ぶ `compat/linux/src/ring.tsr`。ELF と動的リンカの読込み・execve は `exec.tsr`、fork したプロセスは `proc.tsr`。NUMA のページの移動は `mem.tsr`） | 4,159 |
| `tests/ktest` | 結合テスト | 1,019 |
| `tests/linux` | 互換レイヤの試験用の Linux 実行ファイル（C、libc なし。Linux 上と Kura 上で同じ結果になる）：`hello.c`（機能の試験）、`httpd.c`（HTTP サーバ）、`dyn.c`（musl と glibc で動的リンクする libc を使うプログラム） | — |
| `verify/` | Z3 の自動検証、Coq の証明（CDT・revoke・fastpath・権限の連鎖）、TLA+ の仕様とモデル検査 | — |
| `tools/kura.py` | ビルド・イメージ作成・署名・QEMU 実行・テスト判定 | — |
| `tools/attest.py` | 遠隔証明の検証者（EK の証明書のチェーンと EK との一致、MakeCredential、Quote の署名と nonce、イベントログの再生、参照値の照合） | — |
| `tools/secureboot.py` | Secure Boot の鍵・Authenticode 署名・OVMF の変数ストアへの登録・KEK・db・dbx の更新・外部の署名器（HSM） | — |
| `tools/covfuzz.py`・`tools/fuzz` | カバレッジに導かれたファジング（サーバ・カーネル・Linux 互換レイヤの IR をホストで計測して動かすファザと、ネットワーク・ファイル・ブロックサーバ・カーネル・Linux 互換レイヤの入力の形）。種は `tests/corpus` | — |

カーネルの特権コードは約 4,800 行（目標 15,000 行以下）。unsafe は 176 箇所すべてに `// SAFETY:` の根拠があり（`tsr audit`）、
`arch/`・`mm/phys` などハードウェアとアセンブリの境界に閉じ込めています（LR-02）。

## 結合テストの結果（詳細設計書 10.3）

QEMU 8（TCG、KVM なし）・OVMF・`-cpu max`・512 MiB・4 コアで全件合格（1・2・8 コアでも合格。1 コアでは SMP の試験を飛ばす）。

| ID | 内容 | 結果 |
|---|---|---|
| T-01 | 渡されていない CPtr への invocation | 合格（FailedLookup） |
| T-02 | Read 権のみの Endpoint へ Send | 合格（PermissionDenied、カーネルの監査リング → 監査サーバのハッシュ鎖に記録） |
| T-03 | 同じ Frame を RW と RX でマップ | 合格（2 回目 IllegalOperation。W+X の値は存在せず InvalidArgument） |
| T-04 | 子を持つ Untyped の revoke と再 retype | 合格（Delete は RevokeFirst、再 retype した Frame はすべて 0） |
| T-05 | ドライバの強制終了 | 合格（試験用ドライバ：root task が 約 7 ms で再起動、通信再開まで 約 18 ms。virtio-net ドライバ（N-7）：約 15〜23 ms で再起動し、TCP の通信が 約 1.1 秒で再開（再送タイマの初期値 1 秒、RFC 6298）。再起動は NR-01 の 1 秒以内） |
| W-1 | ウォッチドッグ（FR-21）：試験用ドライバを syscall をしない無限ループに入らせる | 合格（`watchdog_ms = 300` で、約 0.4 秒で見つけて再起動し、応答が戻る。止まった Call は InvalidCapability で終わる） |
| W-2 | 再起動をまたぐ状態（FR-21） | 合格（`state_kib = 4` のページの数が再起動の後も続き、サーバは再起動の回数と理由（ウォッチドッグ）を ServerInfo で知る） |
| W-3 | 頼るサーバに続く再起動（FR-21） | 合格（`restart_with = "drv"` の試験用のサーバ drvdep が、drv の再起動（異常終了・ウォッチドッグとも）の後に続けて再起動し、応答する） |
| T-06 | badge 443 で 80 番ポートを待受 | 合格（PermissionDenied、443 は可） |
| T-07 | `../../etc` を含むパス | 合格（PermissionDenied。/srv/www/index.html は読める） |
| T-08 | 予算 1 ms / 周期 10 ms の無限ループ（高優先度） | 合格（他スレッドの起床の遅れは数 ms まで。計測の間だけ ktest を優先度 150（同じコアの httpd・nginx の 100 より上、無限ループの 200 より下）に上げ、同じ優先度のサーバとの順番の待ちを除く） |
| T-09 | 署名されていない root task で起動 | 合格（ブートローダが REFUSED で停止、`test-unsigned`） |
| LR-08 | 非同期ランタイム：1 本のスレッドで 7 つのタスク（Notification のビットを待つ 2 つ、20 ms・40 ms に送る 1 つ、60 ms の時計、永久に待つものと孫、それらの親）を動かす | 合格（ビットは 20 ms・40 ms、時計は 60 ms で起き、親が永久に待つタスクを孫ごと取り消し（後始末が 1 回ずつ呼ばれる）、全体は 60 ms。カーネルの中で眠ったのは 5 回、poll は 17 回で、忙しく回らない） |
| C-1〜C-3 | RTC を 2026-01-02 にして起動し、ホストの NTP サーバ（問い合わせごとにまず originate の違う 2030 年の偽の応答、次に正しい応答）に合わせさせる（FR-26） | 合格（NTP サーバがカーネルの時計を合わせ（出どころ CLOCK_SRC_SET）、ゲストの実時間がホストの時刻の ±5 秒に入る（`CLOCK-CHECK`）。ClockControl を持たない ktest は合わせられず、偽の応答はすべて拒まれる） |
| SB-1 | UEFI Secure Boot（PK・KEK・db を登録した OVMF）で起動（FR-01） | 合格（ブートローダは SecureBoot = 1・SetupMode = 0 を読み、root task・ktest まで状態が届く。`test-secureboot`：未署名・改ざん・db にない鍵のブートローダはファームウェアが Access Denied、署名のない更新はブートローダが拒否） |
| T-10 | Call / ReplyRecv の往復 | 合格（20,000 往復が正しい。パッシブサーバへの予算の貸出しと fastpath を通る）。往復のサイクル数は下の「性能の測定」 |
| P-1 | 性能の測定（PR-01・PR-02・PR-03。PR-04・PR-09 は ktest の開始・終わりに出す） | 合格（64 バイトのメッセージの IPC、ほぼ空のシステムコール、別のアドレス空間のパッシブなエコーサーバ（手で組み立てた機械語）との IPC を各 2 万回以上、すべて正しい。値は下の「性能の測定」） |
| IPC-STRESS | IPC の返信の取違えの負荷試験（`test-ipc-stress`） | 合格（P-1 の 2 つの往復（同じ空間への 64 バイト・別の空間へ）を 1 回 4 万往復として KURA_IPC_STRESS 回。奇数回目は 0.2 ms ごとに目覚める高い優先度のスレッドが割り込む。4 コア・1 コアで各 80 万往復、取違え 0。P-1 は手元で一度だけ往復の値が合わずに失敗したが（原因の詳細は出していなかった）、この試験と 80 回以上の起動では再現しない。取り違えたときは、その往復の番号・期待値・受け取った値・エラー・ラベル・長さを出す） |
| KEYS-SIGN | 鍵管理サーバの Ed25519 の署名 | 合格（64 バイトの署名が公開鍵で検証に通り、同じメッセージなら同じ署名。1 バイト変えたメッセージ・署名は拒まれ、512 バイトを越えるメッセージは Range。ホストの `SIGN-CHECK` が Python の cryptography で独立に検証し、公開鍵が機械の秘密から導いたものと一致することも確かめる） |
| T-11 | タイムアウト 10 ms の Recv | 合格（約 10.5 ms で Timeout） |
| T-12 | io_uring を使う nginx | 合格（`test-nginx`：上流の nginx 1.24.0 を musl で静的リンクしたものが、ホストからの HTTP 要求に virtio-net と TCP/IP スタック経由で答え（静的ファイル・sendfile・keep-alive・範囲の要求・404）、/data にアクセスログを書き、SIGTERM で正しく終わる。master と 2 つの worker のプロセスで動き、要求は worker が処理する。上流の nginx は io_uring を使わず epoll を使うため、io_uring は次の静的実行ファイルで確かめる。`tests/linux/hello.c`：ファイル・ソケット・epoll・sendfile・io_uring の読取り・clone と futex。`tests/linux/httpd.c`：ホストからの HTTP 要求に virtio-net と TCP/IP スタック経由で答え、256 KiB のファイルを壊さずに返す（TCG で 約 300 KiB/s）。対象外の io_uring の操作は -ENOSYS となり監査に記録される） |
| T-13 | 64 コア・2 NUMA ノード | 一部合格（4 コア・2 ノードで `test-numa`：全コアでスレッドが動き、各コアのカーネルデータとサーバのメモリがそのコアのノードにある。Linux のプロセスが `sched_setaffinity` で別のノードのコアへ移るとページ（334 ページ）もそのノードへ移り、中身が変わらず、`move_pages` で 1 ページを戻せ、元のコアへ戻るとページも戻る。コア数は 8 まで確認） |
| K-1 | ユーザのスレッドが CPU の入口の領域を読む（KPTI、SR-06） | 合格（カーネル専用の非公開のページは Not Present のフォールト（エラーコード 0x4）、入口のページは保護違反（0x5）。ユーザ用の表にカーネルの非公開のページがないことを確かめる） |

SMP の試験（FR-10）：

| ID | 内容 | 結果 |
|---|---|---|
| S-1 | 各コアに置いたスレッドが同時に動く | 合格（コアごとに別の APIC ID、ktest は core 0 で計算を続けたまま） |
| S-2 | 別のコアで動いているスレッドを Suspend | 合格（直ちに止まり、Resume で再開） |
| S-3 | 動いているスレッドの SetAffinity | 合格（別のコアへ移り、APIC ID が変わる） |
| S-4 | コアをまたぐ Call / ReplyRecv | 合格（2,000 往復とも正しい） |
| S-5 | 別のコアで読み続けているページの Unmap | 合格（TLB シュートダウンにより直ちに読めなくなる） |
| S-6 | 別のコアで動いている最中のスレッドを Untyped ごと消し、メモリを再利用 | 合格（退避の要求により、解放後のメモリに書き込まれない） |

ファイルシステムの試験（FR-22・FR-24・SR-08、ブロックサーバと virtio-blk の上の /data）：

| ID | 内容 | 結果 |
|---|---|---|
| F-0 | 前の起動で書いたファイルを読む（`test-persist` の 2 回目） | 合格（既存の KuraFS をマウントし、64 KiB が一致） |
| F-1 | ディレクトリを作り、200 KiB（間接ブロックを使う大きさ）を書いて読み返す | 合格（TCG で 書込み 約 1.4 秒、読込み 約 1 秒） |
| F-2 | 切り詰めてから、離れた位置に書いて伸ばす | 合格（間は 0 で読める） |
| F-3 | 名前の変更・一覧・空でないディレクトリの削除・削除 | 合格（空でなければ拒否） |
| F-4 | badge による権限 | 合格（/srv/www の権限では /data に触れず、/data の権限では /srv/www に触れない。.. でも出られない。PermissionDenied は監査に記録） |
| F-5 | 64 KiB を書いて fsync | 合格（QEMU の終了後、ホストがディスクから読んで一致を確認） |
| F-6 | 消したディレクトリのブロック（キャッシュに残ったもの）を新しいファイルと間接ブロックが再利用 | 合格（どのブロックも 0 から始まる。以前は古いディレクトリ項目がブロック番号として読まれ、test-persist の DISK-CHECK がまれに失敗した） |
| F-8 | シンボリックリンク | 合格（相対・絶対・ディレクトリへのリンクを辿って読める、readlink、FS_O_NOFOLLOW でリンクそのものの Stat（種別 3、0777）、辿らずに書く・輪は TooManyLinks、/srv/www と `../audit` へのリンクは辿った先で PermissionDenied、既にある名前は DeleteFirst、unlink はリンクだけを消す。QEMU の終了後にホストが `/data/ktest.lnk` の形を確かめる） |
| F-9 | パーミッションと所有者 | 合格（0444 のファイルは書けず読める、0200 は開けないが FS_O_PATH で Stat できる、w のないディレクトリには作れず消せない、x のないディレクトリは通れない、chown・FS_ID_KEEP、fchmod、Mkdir のモードと所有者、/data・/data/audit・/srv/www のモードは変えられない） |
| F-10 | /tmp（メモリの上の KuraFS） | 合格（作成・読み書き・ディレクトリ・/data からのリンク・中での改名、/data への改名は Alignment（EXDEV）、FS_DIR_TMP のない相手は PermissionDenied、ルートは 1777、約 1,895 KiB 書くと NotEnoughMemory になり、消すと空きが戻る） |
| F-11 | 利用者の区別（badge の uid・gid） | 合格（3 人の利用者：所有者・グループ・その他の欄、作ったものの所有者は作った利用者（頼んだ所有者は使わない）、所有者でない chmod・chown と自分以外の uid・gid への chown は PermissionDenied、sticky の /tmp で他人のファイルを消す・改名するのは PermissionDenied、利用者でない相手は以前どおり） |
| F-12 | ハードリンク | 合格（リンク数 2・同じ識別子、片方で書けばもう片方で読める、元を消しても残る（リンク数 1）、ディレクトリ・/tmp へ・既にある名前・/data/audit へは拒む、同じ inode の名前どうしの改名は何もしない、置き換えた先はリンク数が減るだけ。ホストの DISK-CHECK が残したハードリンクとすべての inode のリンク数を確かめる。Linux の link・linkat・st_nlink・st_ino も） |
| F-7 | 二重間接ブロックを使う大きなファイル：間接と二重間接の境目（4,276,224）をまたぐ書込み、3 GiB の先への書込み、最大の大きさ（4,299,243,520）の末尾と、その先への書込み・切り詰めの拒否、二重間接の範囲の途中への切り詰めと伸ばし直し、全部の切り詰め、削除 | 合格（穴あきなので割り当てるのは数ブロック。穴は 0 で読め、切り詰めで解放した所も 0。番号の表は空になれば解放され、QEMU の終了後にホストが `/data/large.bin` の内容と、ビットマップに漏れがないことを確かめる） |
| LINUX-TEST udp・udp6・signal・pipe | Linux の実行ファイルから UDP（ループバックで sendto・recvfrom・connect・poll。AF_INET6 の ::1 で sockaddr_in6 と 3,000 バイトのデータグラム）、シグナル（ハンドラと siginfo・マスクと保留・SIG_IGN・SIGSEGV のハンドラでページを直して再実行・alarm と pause の EINTR・syscall をせずに回るループへの SIGALRM・同じく回る別のスレッドへの tgkill・ハンドラの前後の FPU と SSE の状態（XMM0〜15・MXCSR が戻り、ハンドラは初期状態の FPU で始まり、フレームの fpregs に中断時の値がある）・AVX の状態（フレームの fpstate が XSAVE の形（UC_FP_XSTATE・FP_XSTATE_MAGIC1/2・XSTATE_BV）で中断時の YMM の上位を持ち、ハンドラが壊した YMM0〜15 が戻る。AVX のない CPU では飛ばす））、pipe2・eventfd・socketpair・poll・select・statx・chdir/getcwd | 合格（同じ実行ファイルが Linux でも同じ結果。IPv6 のないホストでは udp6 を飛ばす） |
| LINUX-TEST disk | Linux の実行ファイルから mkdir・open（O_CREAT・O_TRUNC・O_APPEND）・write・pwrite64・fsync・read・fstat・ftruncate・rename・getdents64・unlink・rmdir | 合格（/srv/www への書込みは EROFS） |
| LINUX-TEST disk: symlink・chmod、tmpfs | symlink・readlink・lstat・stat・O_NOFOLLOW、chmod・access・chown、/tmp への作成・読み書き・stat・/data への改名・削除 | 合格（lstat は S_IFLNK、stat は作成時のモード（umask を引いた 0640）と uid 1000、O_NOFOLLOW は ELOOP。0444 のファイルへの書込みは EACCES（EROFS ではない）、他人への chown は EPERM。/tmp から /data への改名は EXDEV） |
| LINUX-TEST file mmap | `/data` のファイルの mmap：MAP_SHARED に書いた内容が pread・別の記述子の MAP_PRIVATE・fork した子から見え、pwrite した内容がマップに見える。MAP_PRIVATE に書いても他には見えない（COW）。読取専用の記述子の MAP_SHARED は mmap・mprotect で書けない（EACCES）。記述子を閉じた後に書いた内容も msync・munmap でファイルに残る（ホストの DISK-CHECK が `/data/mmap.txt` を確かめる） | 合格（7 ページをページキャッシュからマップし、そのうち 4 ページは既にあったもの。互換レイヤの数で確かめる） |
| LINUX-TEST fork・execve・dyn | fork（子のメモリは写しで親から見えない・パイプを共有・getppid・終了コードを wait4 で受け取る・子が終わるとパイプが EOF）、子がいないときの wait4（ECHILD）、書込み時の複製（fork の後に親と子が書いたページ（アプリの命令による書込みと、read で互換レイヤが書くもの）が相手に見えない。Kura では fork が 1 MiB を写さずに共有し、書いたページだけを写したことを互換レイヤの数で確かめる）、pause で待つ別のプロセスへの kill（wait4 の状態がシグナル番号）、fork した子での execve（引数と環境変数を渡す）で musl と glibc の動的リンクのプログラム（PIE、PT_INTERP の動的リンカが libc.so を mmap して再配置。stdio・malloc（1 MiB）・qsort・fopen・snprintf）、vfork と execve、共有ライブラリのページの共有（動的リンカ・libc.so のページを 2 つ目以降のプロセスがキャッシュから共有する）、execve の失敗（ENOENT・ENOEXEC で元のプログラムのまま） | 合格（fork・wait4・kill は Linux でも同じ結果。dyn-musl・dyn-glibc が自分の結果を `LINUX-TEST: dyn-<libc> ok` で出し、終了コードを親が確かめる） |
| J-1 | ブロックサーバをジャーナルのコミットの記録を書いた直後に異常終了させる | 合格（root task が再起動し、ブロックサーバが確定済みのトランザクションを書き直す。書いた内容はホストの検査で確認） |
| B-1 | 通常の動作での改ざんの検知 | 合格（0 件。すべての読込みが tag で検証される） |
| test-tamper | 停止中にホストで /data/ktest.bin の暗号文を 1 ビット変えて起動 | 合格（ブロックサーバが「data block was modified」として拒み、監査に記録。F-0 は読めずに失敗する） |
| TPM-1〜3 | TPM の状態・PCR 9・カウンタの権限 | 合格（計測・封印・版の確認・PCR 8 を閉じた後は封印した鍵を読めないこと・所有者とロックアウトの認可が設定済みなこと（TPM サーバが TPMA_PERMANENT で確かめる）。PCR 9 はホストの再計算と一致し、PCR 4 のブートローダの計測値はホストで計算した Authenticode のハッシュと一致（`TPM-CHECK: PASS`）。カウンタを進められるのはブロックサーバだけ） |
| test-tpm-seal | 鍵の封印 | 合格（ESP に鍵がなくても 2 回目に /data を読める。ブートローダを 1 バイト変えると TPM が鍵を出さず、ストレージは使えない） |
| test-rollback | ディスク全体の差戻し・古い版のイメージ | 合格（ブロックサーバが「ROLLBACK DETECTED」として拒む。版 2 の後の版 1 はブートローダが拒む） |
| AT-1〜AT-5 | TPM の遠隔証明（SR-07） | 合格（AT-1：ブートローダが渡したイベントログ（約 8.5 KiB、40 件、ExitBootServices の記録を含む）を再生した PCR 0〜9 が TPM の値とすべて一致。AT-2：nonce を入れた Quote の extraData と pcrDigest が正しい。AT-3：遠隔証明の権限のない送信権では Quote もログも拒まれる。AT-4：ホストの検証者が TCP で AK と EK の結び付き（ActivateCredential）・Quote の署名と nonce・ログの再生・参照値・EK の証明書（swtpm_localca の根の CA ← 中間の CA ← EK の証明書、公開鍵が EK と一致、偽の証明書は拒む）を確かめ、合格と通知する（`ATTEST-CHECK: PASS`）。AT-5：製造者が NV に入れた EK の証明書（1016 バイトの DER）を少しずつ読め、権限のない送信権では拒まれる） |
| test-sb-rotate | Secure Boot の鍵の入れ替え（PK・KEK・db）と古い鍵の失効 | 合格（7 回の起動：PK を古い PK の署名で置き換え（PCR 7 を予測して封印し直す）→ KEK を新しい PK の署名で置き換え → 新しい KEK の署名で db に新しい証明書 → 新しい db の鍵で外部の署名器（openssl、秘密鍵を Python に読ませない）が署名したブートローダに更新し、PCR 4 と PCR 7（検証する db の証明書の記録）を予測して封印し直す → 新しいブートローダが鍵を取り出し、古い db の証明書を dbx で失効 → 入れ替え後も鍵が出て ktest・遠隔証明が合格。古い鍵のブートローダは Access Denied。古い KEK・db の鍵、KEK の鍵で署名した KEK の更新、古い PK で署名した KEK の追記と PK の置き換えはファームウェアが拒み、2 つの証明書の PK はブートローダが断り、動いているブートローダの証明書の失効と、失効した鍵で署名したブートローダへの更新はブートローダが断る） |
| test-shim | Microsoft の鍵との共存（shim） | 合格（Microsoft の PK・KEK・db だけを登録したファームウェアで、Microsoft が署名した shim 15.8 → MokList の Kura の証明書で確かめた Kura のブートローダ → ktest がすべて合格し、遠隔証明の検証器が PCR 4 の shim と Kura のブートローダを確かめる。Kura のブートローダを直接起動するとファームウェアが Access Denied、MokList がなければ shim が Verification failed） |
| test-dbx | Secure Boot の dbx の更新 | 合格（KEK の署名の更新で、ブートローダが PCR 7 を予測して置き場 B に封印し直してから dbx に足し、次の起動は置き場 B から鍵が出て A を消す。失効させたブートローダはファームウェアが Access Denied。db の鍵の署名の更新はファームウェアが拒み、自分を失効させる更新はブートローダが拒み、同じ更新の再適用は何もしない） |
| test-fw-update | ファームウェアの更新（PCR 0） | 合格（署名した申込みで、置き場 B に「次の 1 回の起動だけ PCR 0 を見ない」封印を作る。版の文字列を変えた OVMF で起動すると窓から鍵が出て、置き場 A に新しい PCR 0 で封印し直し、B を消す。古いファームウェアの申込みと署名の壊れた申込みは拒む。窓を開いた後に鍵を使わない起動を挟むと、TPM のリセットの回数が合わず鍵は出ない） |
| test-fw-ref | ファームウェアの更新（ベンダの参照値による PCR 0 の予測） | 合格（参照機（使い捨ての TPM）で計測した更新後のファームウェアの PCR 0 のイベントの並びは、extend すると表示された PCR 0 になる。開発用の鍵で署名した偽の参照値は拒む。ベンダの参照値（SVN 2）で置き場 B に予測した PCR 0 で封印し（窓は開かない）、新しいファームウェアでは置き場 B から通常のポリシーで鍵が出て置き場 A を消す（ktest・遠隔証明も合格）。古いファームウェアの参照値（SVN 1）は TPM の記録で拒む。ファームウェアを戻すと鍵は出ない） |
| test-loader-update | ブートローダの更新 | 合格（版 1 が鍵を置き場 B に封印し直して版 2 を入れる。版 2 は ESP の鍵なしで /data を読み（F-0）、置き場 A を消す。署名済みの版 1 への差戻しと署名の壊れた申込みは拒む。版 1 に戻すと TPM が鍵を出さない） |
| A-1 | 監査ログがディスクにあり、前の起動から続いている | 合格（起動の番号は 1 回目で 1、`test-persist` の 2 回目で 2） |
| A-2 | 出来事を記録させて読み返し、ハッシュ鎖をすべて検証 | 合格（通し番号・起動の番号・送り手の badge が正しく、ディスクの全記録の鎖が一致し、最後の記録がメモリの鎖と一致） |
| A-3 | /data の権限（FS_DIR_DATA）で /data/audit に触れない | 合格（一覧・作成（`..` 経由も）・改名での持ち込み・削除はすべて PermissionDenied） |
| A-4 | /data/audit は追記専用 | 合格（先頭への書込み・切詰め・O_TRUNC・改名・ディレクトリの削除は拒否。大きさは変わらず、鎖は検証できる） |
| A-5 | 記録があふれても大事な記録を失わない | 合格（L_TCB_SET_AUDIT のスレッドの 50 回のページフォールトは記録されない。同じフォールトの 1,000 回のループは ProcessFault 1 件と FaultRepeat 10 件。CapGrant を 400 件出した直後の権限の拒否も 1 回で記録される） |
| AUDIT-CHECK | QEMU の終了後にホストで監査ログを検査 | 合格（ディスクを復号して /data/audit のすべての記録の通し番号の連続とハッシュ鎖を検証。`test-persist` では 2 回の起動（boots 1,2）にまたがって鎖が続く） |
| DISK-CHECK | QEMU の終了後にホストでディスクを検査 | 合格（機械の秘密から鍵を導いてヘッダの HMAC・ハッシュの一覧・全ブロックの tag を検証して復号。平文がディスクにないこと、ファイルの内容、使用中のブロックがビットマップと一致し二重使用も漏れもなし、二重間接ブロックを辿った穴あきファイルの内容） |

ネットワークの試験（FR-22・FR-23）：

| ID | 内容 | 結果 |
|---|---|---|
| N-1 | virtio-net と DHCP | 合格（10.0.2.15/24、ゲートウェイ 10.0.2.2） |
| N-2 | ICMP エコー（ゲートウェイへ ping） | 合格 |
| N-3 | 外への TCP 接続でホストのエコーサーバと 8,000 バイトを往復 | 合格（内容が一致、約 30〜45 ms） |
| N-4 | 待受のないポートへの接続 | 合格（RST で拒まれ、ERR になる） |
| N-5 | 外への接続を許されていない送信権での接続 | 合格（PermissionDenied、監査に記録） |
| N-6 | UDP（一時ポートから送り、ホストのエコーを受ける） | 合格 |
| I-2 | ドライバにわざと MSI-X の表を書き換えさせ、他のデバイスの割込み再マップの項目・作られていない項目・互換形式で割込みを出させる（SR-03） | 合格（前の 2 つは送信元の不一致（理由 0x26）・項目なし（0x22）で拒否されてフォールトが 2 つ記録され、ドライバには 1 つも届かない（`MSI-CHECK`）。互換形式は実機では CFI = 0 で拒否されるが、QEMU 8.2 の intel-iommu は CFI を実装せず通すため数えない） |
| I-1 | ドライバにわざと DMA 用メモリの外（IOVA 0x1000_0000）を読む送信を渡させる（SR-03） | 合格（IOMMU が拒んでフォールトを記録。アドレスと数を root task 経由で確認。壊れたデバイスは N-7 の再起動で直る） |
| KM-1 | 鍵用の Untyped から Endpoint を作る（SR-10） | 合格（InvalidArgument。作れるのは 4 KiB の Frame と小さい鍵用の Untyped だけ） |
| KM-2 | 鍵用の Frame の Copy・物理アドレスの取得・実行可のマップ・IPC バッファへの使用 | 合格（IllegalOperation・0・PermissionDenied・IllegalOperation） |
| KM-3 | 鍵用の Frame の Move と読み書き可のマップ | 合格（作ったときは 0、書いたものが読める） |
| KM-4 | 鍵用の小さい Untyped に Frame を作って書き、Revoke して作り直す | 合格（前の内容は残っていない） |
| CET-1 | シャドースタックのページ（`MAP_SHSTK`）を読み、別スレッドで普通に書く。書込み権のない Frame・鍵用の Frame・未定義の種類でマップする（SR-05） | 合格（読めて 0、書込みはページフォールト（書込み・保護違反）、マップは PermissionDenied・PermissionDenied・InvalidArgument） |
| CET-2 | `L_TCB_SET_CET` に未定義の旗・CPU にない機能・8 バイト境界でないシャドースタックの先頭を渡す | 合格（InvalidArgument・IllegalOperation（CET のない CPU）、root task が有効にした機能と一致） |
| CET-3 | IBT の有効なスレッドで ENDBR64 のない位置へ間接呼出し、シャドースタックの有効なスレッドを動かす | CET のない CPU では SKIP（実機で未確認。CET のある CPU では #CP（エラーコード 3）と正常な動作を期待する） |
| N-7 | virtio-net ドライバの強制終了（T-05 の NIC 版） | 合格（root task が DMA を止めて再起動し、ドライバはデバイスを初期化し直す。TCP は再送で回復） |
| CON-1 | virtio-console（FR-22） | 合格（ktest がホストの端末へ `KURA-CON-PING n` の行を書き、tools/kura.py の返す `KURA-CON-PONG n` を読む。デバイスがなければドライバが FailedLookup を返すことを CON-0 で確かめる） |
| DRV | 代わりのドライバ（`test-drivers`） | 合格（virtio-blk・virtio-net の代わりに NVMe（1b36:0010）と Intel 82574L（8086:10d3）で起動し、root task が `nvme.elf`・`e1000e.elf` を動かす。ktest の全項目・DISK-CHECK・HOST-HTTP が通る。e1000e は受信キュー 2 つの RSS で、N-18 が合格） |
| IOMMU | AMD-Vi（`test-iommu`）と x2APIC（`X2APIC-CHECK`） | 合格（Intel VT-d の代わりに QEMU の amd-iommu（割込みの再マップつき）で起動し、ktest の全項目・DISK-CHECK・HOST-HTTP・CON-1・MSI-CHECK が通る。I-1：カーネルはイベントログの IO_PAGE_FAULT を読むが、QEMU 8.2 の amd-iommu はイベントログに書かない（書くのを止める条件の検査が常に真になる不具合）。ページのフォールトでは IOMMU 自身の PCI の状態（Signaled Target Abort）だけが立つので、ログが空ならカーネルはそれをアドレス不明のフォールトとして数え、I-1 はフォールトが増えたことで確かめる。I-2 は、QEMU の amd-iommu が拒否した割込みを記録しないため、届かなかったこと（MSI-CHECK）で確かめる。X2APIC-CHECK は、Local APIC のモードと割込み再マップ表の形が CPU・IOMMU に合っていること：GitHub Actions の KVM では x2APIC モードで、VT-d の表は x2APIC の形（EIM、32 ビットの届け先）。手元の TCG（QEMU 8.2）は CPU に x2APIC がないので xAPIC） |
| N-8 | セグメントを両方向で 8 個に 1 個わざと落としながら、ホストのエコーサーバと 64 KiB を往復（`NET_TEST`、ktest だけの権限） | 合格（内容が一致。約 5〜6 秒、落とした 29 個を高速再送・NewReno の抜けの送り直し・再送タイマで回復、順序の乱れたセグメントを保持） |
| N-9 | 自分のアドレスへの TCP（両端とも Kura の TCP。送るときと受けるときにそれぞれ 12 個に 1 個（自分宛てでは約 16%）を落としながら 256 KiB を一方向） | 合格（SACK の範囲を約 400 受け取り、抜けだけを約 30 回送り直す。約 2〜5 秒（TCG）。受信側のウィンドウを開く確認応答が落ちたときはゼロウィンドウの探査（間隔は最大 2 秒）で立ち直る） |
| N-10 | MTU を越える 6,000 バイトの UDP データグラムをホストと往復（`NET_SEND_MORE`・`NET_RECV_PARTIAL`） | 合格（5 つの断片に分けて送り、slirp が断片で返したものを組み立てる） |
| N-11 | IPv6：ルータ広告からアドレスを自動設定し（SLAAC）、slirp の仮想ホスト fec0::2 へ ping6 | 合格（EUI-64 のアドレスは N-16 の模擬ノードが守るため、作り直したインタフェース ID のアドレス。近隣探索で解決し、ICMPv6 のエコーが返る） |
| N-12 | IPv6 の TCP（自分のグローバルアドレスへ、送受信それぞれ 12 個に 1 個を落としながら 64 KiB） | 合格（内容が一致。受け付けた側の相手のアドレスが IPv6（`NET_PEER6`）） |
| N-13 | IPv6 の UDP（6,000 バイト） | 合格（断片ヘッダで分けて送り、組み立てて受け取る） |
| N-14 | アプリとネットワークサーバの共有リング（ゼロコピー）：自分への TCP の両端をリングに結び付けて 1 MiB | 合格（内容が一致、IPC はデータを運ばず知らせ 128 回。リングのソケットへの NET_SEND・NET_RECV は拒否、相手が閉じたことがリングの状態に出る。参考：リング 1 MiB 1,601 ms、IPC 256 KiB 1,154 ms） |
| N-16 | 重複アドレス検出（DAD）と DHCPv6。QEMU のハブで、slirp と同じリンクにホストの模擬ノード（`tools/kura.py` の `link_sim`、UDP の dgram ネットデバイス）を置く。模擬ノードは M・O フラグのルータ広告を送り、ゲストの EUI-64 の SLAAC アドレスと DHCPv6 で最初に申し出たアドレス（fec0::d0:1）を近隣広告で守り、DHCPv6 のサーバとして答える | 合格（5 つのアドレスで DAD、重複 2。SLAAC は RFC 7217 の方式でインタフェース ID を作り直し、DHCPv6 は Decline を送って fec0::d0:2 を得て、T1 ごとに Renew。DNS は fec0::3。ホスト側の `LINK-CHECK` も、リンクローカル・SLAAC 2 つ・DHCPv6 2 つの DAD の近隣要請と Solicit・Request・Decline・Renew を確かめる） |
| N-15 | 共有リングの再利用と権限 | 合格（閉じたソケットのリングを次の接続で使い、ホストと 64 KiB をエコー。ポリシーで許していないリング番号と、別の badge のソケットの結び付けは拒否） |
| N-17 | UDP の共有リング（ゼロコピー）：UDP のソケットをリングに結び付け、IPC のソケットとループバックで 40 個ずつ往復させ、ホストの UDP のエコーサーバと 6,000 バイトを往復させる | 合格（データグラムの境界・送信元・内容が一致。リングの側は 40 個を 4 回の知らせで送り、受け取りは IPC なし。6,000 バイトは IP の断片で送り、組み立てた戻りがリングに置かれる。リングのソケットへの SendTo・RecvFrom と、長さの壊れた記録は断られる。Linux 互換レイヤ（hello-linux）の UDP もリングで運ばれる：`UDP-RING-CHECK: PASS hello-linux 5 datagram(s) sent and 5 received`） |
| N-18 | NIC の RSS（`test-drivers` の e1000e だけ。virtio-net では SKIP） | 合格（受信キュー 2 つ、キュー 0 はコア 1・キュー 1 はコア 2 の MSI-X（再マップ）。16 本の TCP の接続で両方のキューに振り分けられ、デバイスが書き戻したハッシュ・種類・キューは 333 個のフレームすべてでドライバの Toeplitz の計算・振り分けの表と一致、不一致 0） |
| T-12-HTTP | ホストからゲストの HTTP サーバへ（ポート転送） | 合格（`HOST-HTTP: PASS`。接続はすべて共有リングで運ばれる：`RING-CHECK: PASS httpd-linux 8 connection(s), 617 bytes in, 263373 bytes out, 44 notification(s)`） |
| T-12-NGINX | 本物の nginx（`test-nginx`） | 合格（index.html・256 KiB（TCG で 約 300〜480 KiB/s）・同時 4 本・404・keep-alive・206。アクセスログの行の数と、要求を処理した worker の pid を ktest が /data で確かめ、SIGTERM で master が worker を止めて回収し終了コード 0。接続は共有リングで運ばれる（`RING-CHECK`）） |

カーネルの単体テスト（ホスト上）：アドレス解決・retype・Copy/Mint/Revoke/Delete・Call/Reply・タイムアウト・スケジューラと予算・Notification・IOSpace（割当て・マップ・世代による古い Unmap の無視）・PCID の貸し借り（同じ VSpace へ戻るときは TLB を消さない・マップを外した／作り直した VSpace は消す・7 つ目で取り上げる）など 13 件が合格。

## 要件の実装状況

○ 実装済み、△ 一部、× 未実装。

| 要件 | 状態 | 内容 |
|---|---|---|
| FR-01 | ○ | UEFI から起動し、署名検証済みの root task に全ケイパビリティを渡す。TPM 2.0 による計測ブートと鍵の封印に対応（SR-07）。UEFI Secure Boot：ブートローダは db の鍵で Authenticode 署名され（`tools/secureboot.py`）、ファームウェアが確かめてから動く。信頼の連鎖はファームウェア → ブートローダ（Authenticode、RSA 2048・SHA-256）→ カーネル・initrd（Ed25519）→ root task。ブートローダは変数 SecureBoot・SetupMode を読んで状態を Handoff・BootInfo・ServerInfo で渡し（SB-1）、Secure Boot の下では署名のない新しいブートローダへの更新を拒む。ファームウェアが未署名・改ざん・db にない鍵のブートローダを拒むことは `test-secureboot` で確かめる。鍵は開発用（`keys/secureboot/`）。dbx（失効）の更新：KEK の鍵で署名した更新（`tools/secureboot.py dbx`）をブートローダが確かめて（自分を失効させない、すでにあれば何もしない）SetVariable で追記し、TPM の封印は PCR 7 を予測して封印し直す（`test-dbx`）。鍵の入れ替え：KEK の追記・置き換え（PK の署名）、db の追記（KEK の署名）、dbx での証明書の失効、署名の鍵を変えたブートローダへの更新（PCR 4・7 を予測）、外部の署名器（HSM）での署名、PK の置き換え（今の PK の署名。`test-sb-rotate`）。Microsoft の鍵との共存：Microsoft が署名した shim から、MokList の Kura の証明書で確かめたブートローダを起動できる（`.sbat` 節つき。`test-shim`） |
| FR-02 | ○ | アドレス空間・スレッドの生成・破棄・一時停止。生成には Untyped が必要 |
| FR-03 | ○ | 256 段の優先度付きプリエンプティブ、コアごとの実行キュー（ビットマップで定数時間）、CPU アフィニティの指定（policy.toml の core、TCB の SetAffinity） |
| FR-04 | ○ | SchedContext の予算と周期（スポラディックサーバ、補充エントリ 8 個） |
| FR-05 | ○ | 4 KiB / 2 MiB ページ、ページテーブル操作、Frame の受け渡しによる共有メモリ、ページフォールトの fault_handler への転送 |
| FR-06 | ○ | カーネルは起動後に動的確保をしない（オブジェクトはすべて Untyped から retype）。言語側で `std = "core"` によりヒープを禁止 |
| FR-07 | ○ | 同期 Call/Reply、非同期 Notification。共有リングは Frame の共有で構成する（パケットは DMA 用メモリの共有、ソケットのデータは `kind = "ring"` の共有リング） |
| FR-08 | ○ | 割込み → Notification の転送（IRQControl / IRQHandler、MSI / MSI-X 用ベクタ 0x30〜0xEF）。virtio-net の MSI-X で使っている |
| FR-09 | ○ | TSC デッドライン（なければワンショット）の APIC タイマ、ティックレス、タイムアウト付き IPC |
| FR-10 | ○ | 最大 64 コア（MADT で列挙し、INIT・STARTUP の IPI で起動）。ビッグカーネルロック（チケットロック。コアごとに取った回数・待ち・保持の時間を数える。カーネルのオブジェクトに触れない時刻の読取りと、ほかに動かすスレッドのない yield の syscall はロックを取らない。ユーザへ戻るときの CR3・IBPB・FS・CET・タイマの書込みと再スケジュールの IPI はロックを放した後に行う、PR-10）、コアごとの実行キュー・タイマ・カーネルスタック、再スケジュール・TLB シュートダウン・スレッドの退避の IPI。NUMA：SRAT を読み、各コアのカーネルデータ（スケジューラの状態・コアごとの領域・スタック）をそのコアのノードに置き、Untyped をノードの境界で分けてノード番号付きで渡す。root task はサーバのメモリをそのサーバのコアのノードから取る。スレッドの移動に合わせたメモリの移動：Linux 互換レイヤは各ノードの Untyped（policy の `numa_mib`）を受け取り、`sched_setaffinity` で別のノードのコアへ移ったプロセスの私的なページをそのノードへ写し替える（`move_pages`・`getcpu` も扱う） |
| FR-11 | ○ | シリアルコンソール、カーネルのパニック・例外時のレジスタ出力、デバッグ用 syscall（無効化可） |
| FR-21 | ○ | ELF のロード、フォールトの検知と再起動。ウォッチドッグ（`watchdog_ms`：計算したまま syscall をしない時間で止まったとみなす）、頼るサーバに続く再起動（`restart_with`）、再起動をまたぐ状態のページ（`state_kib`）（W-1〜W-3） |
| FR-22 | ○ | virtio-net（`servers/vnet`）・virtio-blk（`servers/vblk`）・virtio-console（`servers/vcon`）・NVMe（`servers/nvme`）・Intel 82574L（`servers/e1000e`）のドライバ（非特権、virtio 1.0 の PCI・MSI-X、共通部分は `libos/src/virtio.tsr`）。PCI の構成空間は root task だけが触り、ドライバには BAR（キャッシュ無効でマップ）・MSI-X のベクタ・DMA 用メモリだけを渡す。ポリシーの `alt_pci`・`alt_image` で代わりのデバイスを指定でき、virtio-blk がなければ NVMe、virtio-net がなければ e1000e のドライバを同じ名前・同じ権限・同じ ABI で動かす（`test-drivers`：NVMe と e1000e で ktest・DISK-CHECK・HOST-HTTP がすべて通る。I-1・I-2・T-05 も e1000e で合格）。virtio-console はホストの端末と 1 行をやり取りする（CON-1）。実機での確認はしていない |
| FR-23 | ○ | TCP/IP スタック（`servers/net`、Tsurugi で新規に実装）：Ethernet・ARP・IPv4・IPv6（近隣探索・SLAAC・拡張ヘッダ・重複アドレス検出（DAD、RFC 4862。nonce 付き、RFC 7527）：どのアドレスも DAD が済むまで使わない。リンクローカルが重複なら IPv6 を止め、SLAAC のアドレスが重複ならインタフェース ID を RFC 7217 の方式で作り直して 3 回まで試す）・DHCPv6 のクライアント（RFC 8415：ルータ広告の M フラグで Solicit・Request・Renew・Rebind により IA_NA のアドレスを得て、DAD で重複なら Decline。O フラグだけなら Information-Request。DNS サーバも得る。MLD の参加報告は送らない）・ICMP・ICMPv6・UDP・TCP・DHCP・IP の断片化と組立て（IPv4・IPv6、16 KiB まで、重なる断片は捨てる）。TCP はウィンドウスケール・タイムスタンプ・SACK（送受信）・順序の乱れたデータの保持・NewReno の輻輳制御（スロースタート・高速再送と高速回復）・RFC 6298 の RTT 推定と再送タイマ・ゼロウィンドウの探査。自分のアドレス宛ては IP 層で折り返す。ソケットは badge に結び付け、待受ポート・外への接続・UDP はポリシーで許可したものだけ。パケットフィルタは既定で全拒否。Linux 互換レイヤは AF_INET6 を扱う。NIC の RSS（受信の振り分け）：e1000e のドライバは root task が 2 つ目の MSI-X のベクタ（policy の `irq_vectors = 2`、次のコアへ、割込みの再マップあり）を渡すと受信キューを 2 つにし、デバイスが IPv4・IPv6 のアドレスと TCP のポートの Toeplitz のハッシュと 128 項目の振り分けの表でキューを選ぶ。ドライバは書き戻されたハッシュ・種類・キューを自分の計算と照らし合わせる（N-18）。キューごとの処理の並列化と virtio-net（試験の環境の slirp は 1 キュー）のマルチキューはない。ゼロコピーはドライバとスタックの間が共有 DMA メモリ、アプリとスタックの間が共有リング（ポリシーの `kind = "ring"`、1 つ 68 KiB：制御ページと受信・送信の 32 KiB ずつ。TCP のソケットの送受信バッファそのものとして使い、IPC は知らせるだけ。UDP のソケットではデータグラムの記録の列） |
| FR-24 | ○ | 改ざん検知付きの読取専用 FS（/srv/www と /srv/etc（アプリの設定、公開しない）、署名済み initrd）と、書き込める FS（/data、KuraFS：ファイル・ディレクトリ・作成・書込み・切り詰め・名前の変更・削除・fsync）。/data はブロックサーバが暗号化・改ざん検知し、操作ごとにジャーナルで原子的に書く。どのディレクトリに触れるか・書けるかは badge で決まる。シンボリックリンク（相対・絶対。途中は常に、最後の名前は lstat・O_NOFOLLOW 以外で辿り、16 回まで。辿った先も公開ディレクトリの許可を最初から確かめ直す）、モード（rwx）と所有者（uid・gid）を inode に持つ。利用者の区別：badge に `FS_BADGE_USER` と uid（ビット 32〜47）・gid（48〜63）を持つ相手は、所有者なら所有者の欄、グループが同じならグループの欄、それ以外はその他の欄で決まり（読む r、書く w、ディレクトリを通る x、中に作る・消す・改名する w と x）、作ったものの所有者は常にその uid・gid、モードを変えられるのは所有者だけ、所有者は自分の uid・gid へだけ変えられ、sticky のディレクトリ（/tmp と /data のルート、1777）の中はそのものかディレクトリの所有者しか消せない・改名できない。Linux 互換レイヤは uid 1000・gid 1000 の利用者。利用者でない相手（サーバ）は以前どおり所有者の欄がそのまま効く。/tmp はメモリの上の KuraFS（2 MiB、起動ごとに空、FS_DIR_TMP を持つ相手だけ。/data との間の改名は EXDEV）。ハードリンク（`FS_LINK`、inode のリンク数。最後の名前を消すまで残る。ディレクトリ・装置をまたぐもの・監査ログの領域には作れない。Linux の link・linkat、stat の st_nlink・st_ino）。`..` はリンクを辿る前にパスの文字の上で処理する。ファイルは最大 約 4 GiB（4,299,243,520 バイト：直接 20 ＋ 間接 1,024 ＋ 二重間接 1,024 × 1,024 ブロック、穴あきファイル可）。ディレクトリは直接と間接まで（66,816 項目）。以前の版のディスクはそのまま使える |
| FR-25 | △ | Linux 互換レイヤ（`compat/linux`）：約 160 の syscall 番号を扱う（ファイル・ディレクトリ・TCP と UDP のソケット・sendmsg/recvmsg・epoll・poll/select・io_uring のサブセット・パイプ・socketpair（SCM_RIGHTS で記述子を渡せる）・eventfd・mmap/brk/mprotect・clone（スレッド）・fork / vfork / clone（プロセス）・execve・wait4・futex・シグナル（sigaction・sigprocmask・kill/tgkill・ハンドラとフレーム・rt_sigreturn・例外の SIGSEGV/SIGILL/SIGFPE・alarm/setitimer・pause/sigsuspend。フレームには FPU・SSE と AVX の状態を Linux と同じ XSAVE の形で保存する：カーネルは CPUID で AVX を見つけたら XCR0 = x87・SSE・AVX を有効にし、スレッドの切替えで xsave / xrstor（832 バイト）を使う）・statx・chdir/getcwd・時刻・乱数・資格情報など。symlink・readlink・lstat・chmod・fchmod・chown・lchown・fchownat・access は KuraFS のリンク・モード・所有者を使う。アプリは uid 1000 なので chown は自分の uid・gid へだけ。時刻の変更など約 10 は受け付けて無視する）。TCP のソケットはポリシーで渡された共有リングでネットワークサーバとデータを受け渡す（ゼロコピー）。対象外の syscall は ENOSYS を返して監査に記録。ptrace は提供しない。1 つの互換レイヤが複数のプロセスを扱う：fork した子は自分の VSpace を持ち、ページは書込み時の複製（COW）で共有する：互換レイヤはページごとに物理ページの記録（元の Frame と参照の数）を持ち、各プロセスには元の Frame の複製をマップする。fork は書ける私的なページを親子とも読取専用でマップし直すだけで写さず、書込みのページフォールト（と互換レイヤ自身がアプリのメモリへ書く前）にまだ共有していればそのページだけを写し、最後の 1 つなら書けるようにマップし直す。署名済み initrd のファイル（`/lib`・`/lib64`・`/bin` など。ファイルサーバが FS_OPEN の MR4 で initrd の中の位置を返す）のページは、内容ごとのキャッシュ（1,024 ページ）から全プロセスで同じ Frame を共有する（動的リンカ・libc.so の mmap と、ELF の読込みでページ全体がファイルの内容のもの。書けば COW で私的になる）。`/data`・`/tmp` のファイルの mmap は、ファイルの識別子（FS_STAT の MR7 = 装置と inode）とページの番号ごとのページキャッシュ（1,024 ページ。マップ中のページだけを持つ）から全プロセスで同じ Frame を使う：MAP_PRIVATE は読取専用で共有して書けば COW、MAP_SHARED は書けるまま共有し（fork の子とも）、書いた内容は munmap・msync・fsync・プロセスの終了と、そのファイルを read・pread・sendfile するときに、互換レイヤが FS_DUP で複製したハンドル（アプリが記述子を閉じても生きる）でファイルへ書き戻す。write・pwrite はキャッシュのページも書き換え、truncate・O_TRUNC は切り捨てたページをキャッシュから外す。読取専用の記述子の MAP_SHARED は書けない（mmap・mprotect が EACCES）（`LINUX-TEST file mmap`）。互換レイヤは子のページを Frame の複製で自分の空間の窓にマップして読み書きし、記述子の表はプロセスごとに持ち（切替えで写さない）、ハンドラ・alarm・作業ディレクトリ・brk はプロセスごとに入れ替え、パイプ・ソケット・ファイルは親子で共有する（閉じるのは最後の参照のとき。SCM_RIGHTS で運ばれている途中の記述子も参照に数えるので、送り手が送った後に閉じても受け手が受け取れる）。上限は 16 プロセス・64 スレッド・プロセスごとに 256 記述子（RLIMIT_NOFILE）・パイプと socketpair 32・epoll 32（各 64 監視）・eventfd 32・運搬中の記述子 32（`LINUX-TEST more than 64 descriptors・12 child processes・SCM_RIGHTS`）。execve は ELF の PT_INTERP の動的リンカ（`/lib`・`/lib64`、署名済み initrd から読取専用）を読み込み、auxv（AT_PHDR・AT_BASE・AT_ENTRY・AT_RANDOM など）を渡す。O_CLOEXEC の記述子を閉じ、ハンドラを既定に戻す。musl で静的リンクした nginx 1.24.0 が master と 2 つの worker で動く（`test-nginx`。nginx のために、FIOASYNC・F_SETOWN・PR_SET_DUMPABLE を受け付け、待受中のソケットへの listen（backlog の変更）・送信バッファが一杯のときの sendfile の EAGAIN・root でない uid を直した）。musl と glibc（Ubuntu 24.04 の libc.so.6）で動的リンクしたプログラムが動く（`LINUX-TEST fork・execve・dyn`） |
| FR-26 | ○ | RDRAND による乱数（鍵管理サーバ）。実時間の時計（`kernel/src/clock.tsr`）：カーネルは起動からの時間に足す差だけを持ち、起動時に CMOS の RTC で決め、NTP サーバ（`servers/ntp`）が SNTP で合わせ直す。合わせられるのは新しいケイパビリティ ClockControl（`L_CLOCK_SET`）を持つサーバだけで、root task がポリシーの `clock = true` のサーバ（NTP サーバ）にだけ複製を渡す。カーネルは 2026-01-01 より前・2100 年より後・未来や 10 秒より古い測定を拒み、合わせるたびに監査に記録する（`AUD_CLOCK_SET`）。誰でも読める（`SYS_DEBUG_TIME` の R9 が実時間、R10 が出どころ）。NTP サーバは問い合わせごとに 64 ビットの乱数を送信時刻の欄に入れ、応答の originate がそれと一致し送信元が問い合わせた相手のものだけを受け付け（偽の応答を拒む）、4 回の測定のうち往復の遅延が最小のものを使い、2 回目からは 1000 秒を超える差を拒む。Linux 互換レイヤの `CLOCK_REALTIME`・`time`・`gettimeofday` とファイルの更新時刻も実時間になった。結合テストでは RTC を古い日付にして起動し、ホストの NTP サーバ（毎回まず偽の応答を返す）で今の時刻に合うことを確かめる（C-1〜C-3、`CLOCK-CHECK`）。NTS（認証付きの NTP）・時計の速さの調整（slew）・IPv6 の NTP サーバは未対応 |
| FR-27 | ○ | 監査サーバが記録（通し番号・起動の番号・時刻・送り手・種別・内容）を SHA-256 のハッシュ鎖でつなぎ、ファイルサーバの /data/audit に追記する（ディスクは暗号化と改ざん検知の上）。起動するとディスクの最後の記録からハッシュ鎖と通し番号を継ぐ。/data/audit は監査サーバ（FS_DIR_AUDIT）だけが使え、ファイルサーバが追記専用にしている（末尾以外への書込み・切詰め・改名はできない）。2,048 件ごとにファイルを分け、8 個を超えたら古いものを消してそのことを記録する。カーネルのリングの追い越し・バッファのあふれは失った件数として記録（どれが失われたかは Lost の値 2 で区別）。記録があふれても大事な記録を失わないように、優先度の低い記録（量が多くなりうる ProcessFault・CapGrant・FaultRepeat）を分ける：カーネルの監査リング（1 ページ）は優先度の高い区画と低い区画（各 63 件）に分かれ、フォールトが続いても権限の拒否などは追い越されない。監査サーバの輪（256 件）の最後の 64 件は優先度の高い記録だけが使う。同じスレッドが同じフォールトを続けて起こすループは、最初の 1 件の後は繰返しの回数が 2 のべきのときだけ FaultRepeat を記録する（1,000 回で 11 件）。ページフォールトを自分で解決するページャは、そのスレッドに `L_TCB_SET_AUDIT`（`AUDIT_QUIET_PAGE_FAULT`）を設定してカーネルに記録させない（Linux 互換レイヤの書込み時の複製・遅延マップ。解決できずにアプリを終わらせたものは互換レイヤが記録する）。読む・検証する API（AUDIT_READ・AUDIT_VERIFY）は AUDIT_BADGE_READER を持つ相手だけ |
| SR-01 | ○ | 全資源をケイパビリティでのみ操作。複製・権限縮小・失効（CDT による revoke） |
| SR-02 | ○ | 各サーバは別アドレス空間・別 CSpace。ドライバの異常終了は他に波及しない（T-05） |
| SR-03 | ○ | Intel VT-d と AMD-Vi（`kernel/src/arch/iommu.tsr`）。カーネルは起動時に DMA の再マップを有効にし、割り当てのないデバイスの DMA はすべて拒否する。IOSpace（デバイス 1 台分の DMA 空間、IOVA 0〜2 MiB）を root task がデバイスに割り当て、ドライバの DMA 用メモリだけをマップする（I-1 で確認）。ドライバを止める間はバスマスタも切る。割込みの再マップ：割込み再マップ表（256 項目）と無効化キューを有効にし、互換形式の割込みは拒否する（CFI = 0）。表の項目は、割り当て済みの IOSpace（＝デバイス）とベクタの IRQHandler の両方を持つ root task だけが `L_IO_BIND_MSI` で作れ、送信元の番号の検査（SVT）付きで「そのデバイスから・そのベクタを・サーバのコアへ」だけを許す。ドライバには再マップ形式のアドレス（項目の番号だけ）を渡すので、MSI-X の表を書き換えても他のデバイスの項目や作られていない項目の割込みは届かない（I-2 で確認）。デバイスはバス 0 だけでなく、root task が ECAM をたどってブリッジの下のバスからも探す（結合テストでは virtio-blk を PCIe のルートポートの下（バス 1）、virtio-net をルートポート → スイッチの下（バス 4）に置く）。コンテキスト表はバスごとに使うときに作り、最大 16 本のバスに対応する。PCIe-to-PCI ブリッジや従来の PCI-PCI ブリッジの下のデバイスは DMA の送信元の番号がブリッジのものに置き換わり、デバイスごとに閉じ込められないので渡さない。非コヒーレントな装置（ECAP.C = 0、表を読むときに CPU のキャッシュを覗かない。QEMU の intel-iommu もこれ）では、カーネルが表（ルート表・コンテキスト表・IOSpace のページテーブル・割込み再マップ表・無効化キュー）を書き換えるたびにそのキャッシュラインを clflush でメモリへ書き戻し、mfence の後で無効化を出す。IOSpace の表は割り当てるときに 16 KiB 全体を書き戻すので、Untyped の前の中身が装置に見えることはない（単体テスト `iospace_noncoherent_flushes`）。x2APIC：CPU が x2APIC に対応していれば Local APIC を x2APIC モードにし（`kernel/src/arch/apic.tsr`、レジスタは MSR、APIC ID は 32 ビット、ICR は 1 回の書込み）、VT-d が拡張割込みモード（ECAP.EIM）に対応していれば割込み再マップ表を x2APIC の形（IRTA.EIME、32 ビットの届け先）にする。EIM がなければ xAPIC の形のままで、APIC ID が 255 を超えるコアには割込みを向けない（単体テスト `vtd_irte_x2apic_format`）。AMD-Vi：IVRS から装置を見つけ、デバイス表（65536 項目、2 MiB を起動の初めに切り出す）のすべての項目を「有効・モード 0・読み書きの許可なし」と「割込みは拒否（IntCtl = 0）」で埋めて、割り当てのないデバイスの DMA と割込みを拒む（項目が無効だと素通りになるため）。IOSpace を割り当てると、その項目が 3 段のページテーブル（VT-d と同じ 4 枚の表を AMD の形で書く）とドメイン番号を指す。割込みの再マップはデバイスごとの表（デバイス表の項目で送信元が決まる）で、表の番号は全デバイスで重ならないように配り、デバイスの表には自分の番号の項目だけを書く。MSI-X にはアドレス 0xFEE0_0000 とデータ（表の番号）を書かせるので、他のデバイスの番号や作られていない番号の割込みは自分の表の空の項目に当たって拒否される（`test-iommu` の I-2・MSI-CHECK）。無効化はコマンドバッファ、フォールトはイベントログ（I-1）。割込みの再マップを使うのは IVRS に IOAPIC の特別な項目があるとき（Linux と同じ判断）。AMD-Vi の 32 ビットの項目の届け先は 8 ビットなので、APIC ID が 255 を超えるコアには向けない（128 ビットの項目（GA・XT）は未対応。QEMU 8.2 の amd-iommu も XT を持たない）。QEMU 8.2 の amd-iommu はブリッジの下のデバイスの送信元の番号を正しく扱えないため、`test-iommu` ではデバイスをバス 0 に置く。SMMU（Arm）は対象外（LR-10 の移植と一緒） |
| SR-04 | ○ | W^X（カーネル・ユーザとも、検証項目 map_wx）、SMEP / SMAP、KASLR（カーネルの位置と物理メモリの写像の位置を乱数で決める） |
| SR-05 | △ | Intel CET（`kernel/src/arch/cet.tsr`）。Tsurugi の `cf-protection`（Tsurugi.toml の target）で、すべての関数の入口に ENDBR64 を置き、ELF に GNU property（IBT・SHSTK）を付ける（ユーザのプログラムは `full`、カーネルは `branch`）。カーネルは CPUID で CET を見つけたら CR4.CET を立て、カーネル自身に IBT（S_CET の ENDBR_EN。システムコール・割込みの入口に ENDBR64）を有効にする（カーネルのシャドースタックは使わない）。ユーザのスレッドは TCB ごと（`L_TCB_SET_CET`）に IBT とシャドースタックを有効にでき、一度有効にしたものは外せない。U_CET・PL3_SSP はカーネルに入るときに TCB に保存し、戻るときに読み込む（コアごとに今の値を覚えて書込みを省く）。シャドースタックのページは新しいマップの種類 `MAP_SHSTK`（R/W = 0・Dirty = 1、書込み権のある普通の Frame だけ）。root task は ELF の GNU property と BootInfo の `cet` を見て、サーバの最初の命令の前にシャドースタック（`SHSTK_VA` の下 16 KiB）と IBT を有効にする（Linux 互換レイヤは CET のない musl のプログラムを動かすので対象外）。#CP（ベクタ 21）は `L_FAULT_CONTROL` のフォールトとして送る。ktest（CET-1〜3）と `CET-CHECK`（全 ELF の property・入口の ENDBR64、カーネルの入口 257 個の ENDBR64）で確かめる。**ただし、手元（QEMU の TCG）にも GitHub Actions の KVM にも CET のある CPU がないため、実行時の強制（#CP・シャドースタックの動作、CET-3）は実機で未確認**（CET のない CPU では、仕組みは無効のまま起動する） |
| SR-06 | ○ | KPTI（`kernel/src/arch/kpti.tsr`、Meltdown 対策）：ユーザのスレッドはカーネルを写さない表で動き、見えるカーネルのページは入口のコード（1 ページ）・CPU の入口の領域（コアごとに 2 ページ）・IDT だけ（起動時の自己検査と K-1 で確認）。グローバルページは使わない。ユーザへ戻る前の verw（MDS 対策）。Spectre v2（`kernel/src/arch/spec.tsr`）：カーネルは retpoline でビルドし（`-mretpoline-external-thunk`、ジャンプテーブルも作らない）、間接分岐が 1 つもないことを CI で確かめる（AP の起動のジャンプも push と ret にした）。拡張 IBRS があれば常に有効、IBRS だけの CPU ではカーネルに入るたびに立てて戻る前に下ろす。STIBP を立て、別のユーザのアドレス空間へ切り替えるたびに IBPB と RSB の埋め直し（SpectreRSB）。PCID（`kernel/src/arch/pcid.tsr`）：コアごとに 6 つの PCID を VSpace に貸し、カーネル用とユーザ用の表を別の PCID（n と n &#124; 0x800）にして、入口・出口の CR3 の切替えと VSpace の切替えで TLB を消さない。古い項目は VSpace ごとの世代で消す。QEMU の TCG は PCID・IBRS・IBPB を持たないため、手元の結合テストでは「なし」の経路を通り、PCID の判断は単体テストで確かめる（KVM のある GitHub Actions では `-cpu max` がホストの機能を見せる） |
| SR-07 | ○ | ローダでカーネルと initrd の SHA-256 と Ed25519 署名・版を検証（T-09）。TPM 2.0（UEFI の TCG2）で、カーネル・initrd・署名ファイルを PCR 9 に計測し、ホストで再計算した値と一致することを確かめる（TPM-2）。機械の秘密は TPM の NV に封印し（PCR 0・2・4・7・8 の PolicyPCR、書込みは所有者の認可で一度だけ）、ブートローダを変えると TPM が出さない（`test-tpm-seal`）。署名済みのブートローダの更新では、動いているブートローダがイベントログから新しい PCR 4 を予測して封印し直し、前の封印を消す（`test-loader-update`）。所有者・ロックアウトの認可は機械の秘密から導いた値。起動した版の最大値を TPM に記録し、古い版を拒む（`test-rollback`）。ファームウェアの更新：署名した申込みで、次の 1 回の起動だけ PCR 0・2 を見ない封印（PolicyPCR ＋ TPM の resetCount の PolicyCounterTimer）を作り、新しいファームウェアで初めて起動したブートローダがその PCR で封印し直す（`test-fw-update`）。ベンダが署名した参照値（PCR 0 のイベントの計測値の並びと SVN）があれば、新しい PCR 0 を予測して窓を開かずに封印し直し、古い SVN は TPM の記録で拒む（`test-fw-ref`）。遠隔証明：ブートローダがイベントログ（ExitBootServices の記録を含む）をカーネル経由で TPM サーバに渡し、TPM サーバが EK・AK（保証階層の主鍵）で Quote・ActivateCredential を提供し、証明のエージェント（`servers/attest`、TCP 7700）を通してホストの検証者（`tools/attest.py`）が EK の証明書（製造者の CA までのチェーンと EK の公開鍵との一致）・AK と EK の結び付き・Quote の署名と nonce・ログの再生・参照値を確かめる（AT-1〜AT-5、`ATTEST-CHECK`） |
| SR-08 | ○ | 実行できるのは署名済み initrd のイメージだけ（Execute 権は root task が付ける）。initrd は全体のハッシュ（dm-verity 相当のハッシュ木はない）。/data はブロックごとの HMAC とハッシュの一覧で改ざんを検知し、ディスク全体を古い写しに戻す攻撃は TPM の単調カウンタ（コミットごとに進める）との照合で検知する（`test-rollback`） |
| SR-09 | ○ | カーネルに暗号はなく、`crypto/` をローダとユーザ空間サーバだけが使う |
| SR-10 | ○ | 鍵用のメモリ領域（`kernel/src/mm/keymem.tsr`）。カーネルは起動時に 2 MiB（2 MiB 境界）を切り出して 0 で埋め、自分の物理メモリの写像から外す（写像の 2 MiB ページを 1 枚消す。自己検査で確認）。カーネル自身が触るのは 0 で埋めるときと機械の秘密を置くときだけで、カーネル用の表にだけある 1 ページの窓に一時的にマップし、外したら TLB を全部（全 PCID・グローバル）消す。領域は鍵用の Untyped（`SLOT_KEY_UNTYPED`）として root task に渡り、そこから作れるのは 4 KiB の Frame とより小さい鍵用の Untyped だけ（カーネルオブジェクトは置けない）。鍵用の Frame は複製（Copy・Mint・IPC）・DMA・物理アドレスの取得・実行可のマップ・IPC バッファへの使用ができず、移動だけができる。作るときと最後のケイパビリティが消えたとき（Delete・Revoke・サーバの再起動）に 0 で埋める（KM-1〜4）。機械の秘密はカーネルが鍵用の Frame（`SLOT_MACHINE_KEY`）に置き、BootInfo・root task のメモリには写さない。root task はポリシーの `key_kib` を持つサーバ（鍵管理サーバ）に、鍵用のページ（`KEY_VA`）とスタックを鍵用のメモリから与え、機械の秘密の Frame を読取専用でマップする。ブートローダは TPM のコマンド・応答の入れ物と手元の写しを 0 で埋め、カーネルはファームウェアが起動中に使ったメモリ（ファイルのキャッシュなど）を使う前に 0 で埋める。結合テストはゲストの物理メモリを QMP で書き出し、機械の秘密が鍵用の領域の外にないことを確かめる（`KEY-CHECK`）。ストレージの鍵を受け取ったブロックサーバ側の鍵は通常のメモリ、ファームウェアの実行時の領域・TPM の内部は対象外 |
| SR-11 | ○ | 権限の拒否・付与・失効・フォールトをカーネルが記録し、監査サーバが SHA-256 のハッシュ鎖で追記して /data/audit に永続化（FR-27）。サーバからのイベントは非同期の送信（nbsend）のため、監査サーバがディスクへ書いている間に届いたものは失われうる（カーネルの記録はリングを通るので失われず、追い越されたときは件数を記録） |
| SR-12 | ○ | Z3 で 12 性質、TLA+ で 3 モデルを検査し、Coq で 24 定理を上限なしに証明（`verify/`。うち 6 定理はコンパイラの出力から自動で訳した `Cap.derive` についての証明、LR-12）。Coq：CDT の挿入・取外し・Move が DFS 順と prev・next のリンクを保つこと（CTE の欄の書換えの水準で）、revoke のループが毎回子孫のない CTE だけを消して止まり子孫を残さないこと、fastpath が最も高い優先度のスレッドを動かし、同じ優先度の他のスレッドがなければ slowpath と結果が一致すること、derive を何回重ねても権限が増えず badge が変わらないこと。CI で毎回検査する。`Cap.derive` 以外の対象の関数は手作業で写している。Isabelle/HOL は使わない（Coq で代える） |
| LR-01〜LR-04、LR-06、LR-07 | ○ | Tsurugi に追加・修正した機能で満たす（下記） |
| LR-05 | ○ | Cap は Copy・Clone を持たない型で、新しいケイパビリティは `derive()`（権限を縮めた子）でしか作れない。複製の `dup()` は廃止した。読むだけのときは `CapView`（Copy だが Cap に戻せず、スロットに入れられない写し）を使い、移動は元を空にする `take()` で行う。CI（`tools/kura.py check-cap`）で、Cap に derive がないこと・`dup` がないこと・Cap を語から組み立てるのが `null`・`new`・`take` だけであること・CapView から Cap を作れないことを確かめる |
| LR-08 | ○ | 非同期ランタイム `kura_libos.task`：1 本のスレッドの上で多数のタスク（`Task` を実装する状態機械）を進める、ヒープを使わない実行器（64 タスク）。タスクは Notification のビット・時刻・子タスクの終了を待ち、動けるタスクがなければ実行器は Notification の受信（期限つき）でカーネルの中で眠る（忙しく回らない）。構造化並行性：親は子孫がすべて終わるまで終わったことにならず、取り消すと子孫ごと（深い方から、各タスクの `cancel` を呼んで）取り消され、子孫でないタスクは取り消せない。届いたビットは待つタスクの 1 つに渡し、待つタスクがなければ残す。起こすもののないタスクだけが残れば行き詰まりとして返す。単体テスト 7 件（偽の時計と事象で）と ktest の LR-08。言語の `async`・`await`（コンパイラによる状態機械への変換）は Tsurugi v0.1 が未対応（E2019）なので、状態機械は手で書く。実行器はタスクの型について総称的で `dyn` を使わず、種類の違うタスクは列挙型にまとめる |
| LR-10 | △ | AArch64（`kernel/port/aarch64`）と RISC-V（RV64・Sv48、`kernel/port/riscv64`）。オブジェクト・CDT・IPC・スケジューラ・invocation・syscall の本体・root task の構築は x86-64 版とソースを共有し（`kernel/src` へのシンボリックリンク）、機械に依る部分（例外の入口・ページテーブルの形・TLB・タイマ・割込み・UART・RTC）だけを `arch/` に書く。共通の層（`kernel/port/common`：Device Tree の解析、4 段の表、トラップの振り分け、ユーザへ戻る前のスケジューリング）は 2 つの移植で共有する。QEMU の virt で移植の結合テスト（`tests/ptest`、下記）がどちらも通る。制限：1 コアだけ（SMP なし）、IOMMU（SMMU・RISC-V IOMMU）なし、デバイスの割込みの転送（GIC の SPI・PLIC）なし（ドライバのサーバは動かない）、UEFI・Secure Boot・TPM なし（QEMU の `-kernel` で直接起動し、イメージは検証しない）、カーネルの物理メモリの写像は RWX、ユーザの浮動小数点は使えない（触るとフォールト）、CET・PCID・KPTI などの x86-64 の対策は対象外（AArch64 は TTBR0/TTBR1 で、RISC-V は U ビットのないカーネルの項目で分ける） |
| LR-12 | △ | 検証用 IR の出力（`tools/vir.py`、`verify/README.md` の「検証用 IR」）。Tsurugi コンパイラが出す LLVM IR（最適化の前、MIR の基本ブロックの形のまま）から選んだカーネルの関数を取り出し、JSON の IR（`build/verify/vir.json`）と Coq の定義（`verify/coq/gen/KuraVir.v`）を自動で作る。`Cap.derive`（と呼び出す `Cap.new` など 7 関数）は、手で写したモデルではなくこの生成物について Coq で証明した（`VirCap.v`：権限は親の権限 & mask で、何回 derive を重ねても根の部分集合、badge は一度付いたら変わらない、正しい入力では panic しない）。CI は毎回、今のコンパイラの出力から作り直したものがリポジトリの生成物と一致することを確かめてから証明を検査する。制限：訳せるのはループのない、物理メモリの写像やグローバル変数を通らない関数だけで（単独で訳せるのはカーネルの 398 関数中 32）、CDT・IPC・スケジューラの証明は手で写したモデルのまま。訳（`tools/vir.py`）と LLVM の最適化・コード生成は信頼の基礎に含む |
| LR-11 | ○ | 再現可能ビルドの検証（`tools/kura.py repro`・`verify-image`、上記）。別の場所・別の環境で 2 回ビルドし直し、起動イメージが 1 バイトも違わないことを CI で毎回確かめる。コンパイラ・リンカの版の固定は対象外 |
| NR-01 | ○ | 異常終了から 約 3 ms で再起動（T-05） |
| NR-03 | ○ | 単体テスト（ケイパビリティ操作・initrd・ELF のファジングを含む）・`tsr audit`・QEMU の結合テスト・QEMU の中での syscall / IPC / Linux 互換のファジングと、ホストでのカバレッジに導かれたファジング（パケット・ディスクの形式・ブロックサーバのジャーナルと電源断・カーネルの IPC とケイパビリティ・Linux 互換レイヤ）。`tools/ci.sh` と GitHub Actions（`TSURUGI_TOKEN` が必要） |

### 性能の測定（PR-01〜PR-04、PR-08、PR-09）

`tools/kura.py test` は ktest の P-1 の値とブートローダ・ktest の開始時刻（TSC）を `PERF:` の行にまとめ、要件と並べる。
要件と比べて判定するのは `/dev/kvm` があるときだけ（TCG の値はエミュレーションの速さで、比べられない）。
GitHub Actions のランナー（KVM。ランナー自体が仮想マシンなので入れ子の仮想化、TSC 約 2.4 GHz）での 1 回分の CI（結合テストの約 40 回の起動。起動時間は `test` の 3 回）の値。下の 2 つの直し（タイマの時刻・ReplyRecv の fastpath）の後で、括弧内の「前」はその前の値（別の日のランナー）：

| 要件 | 内容 | 目標 | 測定値（GitHub Actions の KVM） | 判定 |
|---|---|---|---|---|
| PR-01 | IPC の往復（同じコア、64 バイト） | 1,000 サイクル以下 | 3,852〜9,345 サイクル（32 バイト・fastpath は 3,324〜8,404。前は 5,489〜15,280） | 未達 |
| PR-02 | システムコールの往復（ほぼ空の SYS_DEBUG_TIME） | 150 サイクル以下 | 1,349〜1,531 サイクル（ロックを取らない経路、PR-10。前は 1,763〜2,803） | 未達 |
| PR-03 | アドレス空間の切替えを伴うコンテキストスイッチ | 1 µs 以下 | 0.83〜1.68 µs（別の空間との IPC の往復 4,332〜8,735 サイクルの半分。前は 1.17〜3.23 µs） | 起動により達成・未達 |
| PR-08 | 起動時間（ブートローダの開始から ktest の開始まで） | 1 秒以内 | 420〜444 ms | 達成 |
| PR-04 | 割込みの遅延（カーネルが割込みを受けてから、起きたドライバのスレッドへ戻るまで。ktest の全体の約 7,000 回） | 99.9 パーセンタイルで 10 µs 以下 | 中央値 0.8〜17 µs（ランナーによる）、p99 14〜100 µs、p99.9 は 100 µs 以上 | 未達 |
| PR-09 | アイドル時のメモリ使用量（カーネルと必須のサービス） | 64 MiB 以下 | 17.7〜25.7 MiB（全体では 56〜64 MiB） | 達成 |

- 最初に測ったとき、IPC の往復は 75,000〜94,000 サイクルだった。原因は、ユーザへ戻るたびに TSC デッドラインと FS ベースの MSR を書いていたこと（仮想マシンではどちらも VM exit になり、入れ子では 1 回が数万サイクル）。
  今は、タイマは「設定済みの時刻より早める必要があるとき」だけ設定し直し（設定済みの時刻の方が早ければ、その時刻の割込みで設定し直すだけ）、FS ベースは値が変わったときだけ書く。これで往復は 1/5〜1/10 になった。
- カーネルは起動時に、経路の部品の 1 回あたりのサイクル数を `kura: cycles per operation` の行に出す。GitHub Actions の KVM では rdtsc 27、CR3 の書込み約 150、verw 約 110、swapgs 2 回 54、FS ベースの書込み約 170、xsave + xrstor 370〜900 に対し、TSC デッドラインの書込みは 13,000〜20,000 サイクル（VM exit）だった。
  ktest の PR-02 の行は、システムコールの往復を「入口からカーネルの時刻の読取りまで」（約 400）と「そこからユーザへ戻るまで」（1,400〜2,000）に分けて出す。
- 2 つ目の原因も直した：タイマの時刻を「今 + 先頭の補充の予算」にしていたため、予算を消費するたびに補充が細かく分かれ（スポラディックサーバ）、先頭の補充を使い切るたびに時刻が早まって MSR を書き直していた（TCG で数えると IPC 2 往復に 1 回）。
  今は「先頭の補充と、その時点までに来ている次の補充を続けて使い切る時刻」にしたので、スレッドが動いている間は変わらない（TCG で書込みが 4 割減。残りは他のサーバのタイムアウトと実際の予算切れで、TCG では時間が 50 倍ほど遅いため多く見える）。
  あわせて ReplyRecv にも fastpath（返信した相手へスケジューラを通さず切り替える）を入れた。この 2 つで IPC の往復は約 3〜4 割縮み、ばらつきも小さくなった（ただし前後の値は別の日のランナーで、TSC デッドラインの書込みは前が 13,000〜20,000、後が 9,000〜12,000 サイクルと、ランナー自体の差も含む）。
- 残りの差も、多くは入れ子の仮想化での VM exit と、KPTI（入口・出口での CR3 の切替え）・IBRS・RSB の埋め直しといった Spectre・Meltdown の対策の費用と考えられる。要件の値は実機（入れ子でない）で確かめる必要がある。
- PR-04 の測り方：カーネルは割込みを受けた直後に TSC を読み、その割込みで起きたドライバのスレッドに持たせ、そのスレッドへ戻る直前までを 32 サイクル幅のヒストグラムに数える（`SYS_DEBUG_STATS`、デバッグ用）。
  デバイスが割込みを出してから CPU が受けるまでは仮想マシンの中からは測れないため含まない。ktest は終わりに全体と、「割込みのとき、ドライバがそのコアで最も優先度が高く予算もあった」ものだけ（優先度の高いスレッドや予算切れを待った分を除く）を出す。
  GitHub Actions では両者はほぼ同じで、遅延はスケジューリングではなくカーネルの経路（割込みの終了の通知（EOI）・他のコアへの IPI・タイマの設定がそれぞれ入れ子の仮想化で VM exit になる）にかかっている。中央値がランナーによって 0.8 µs と 17 µs に分かれるのも、ランナーの仮想化の支援（APICv など）の違いと考えられる。実機で確かめる必要がある。
- PR-09 の測り方：RAM（使えるメモリとローダのデータ）から、Untyped（とそこから作った Untyped）の空いている部分を引いたものを使用量とする。ktest の開始時に測り、root task が出すサーバごとの使用量から、アプリと試験用のサーバ（Linux 互換レイヤ・httpd・drv・ktest）の分を引く。
  内訳はローダのデータ（カーネルの像・ページテーブル・initrd）6.8〜14.8 MiB（OVMF の版で変わる）、必須のサービス 5.1 MiB、root task と共有のメモリ 5.8 MiB。
- PR-05〜PR-07（HTTP のスループットと遅延、25GbE）は、Linux との比較や実機の NIC が要るため未評価。
- PR-10（スケーラビリティ）：ktest がビッグカーネルロックの統計を測る（`KTEST: PERF PR-10`、`PERF: PR-10`）。
  時刻の読取り（ロックを取らない）と空の統計の読取り（ロックを取る）を 1 コアと ktest 以外の全コアで同時に繰り返し、1 秒あたりの回数の伸びを比べる
  （下の GitHub Actions の値は、ロックを取る側の基準に yield を使っていた前の版のもの）。
  測った結果からロックを細分化したのは、最も多く呼ばれる時刻の読取り（ドライバの待ち・`busy_ns`）の syscall だけ。
  これをロックの外に出した（呼んだスレッドの context だけを書き、要求の IPI はユーザへ戻った直後に入口で処理する。`verify/tla/KuraSmpSync.tla` で検査）。
  GitHub Actions の KVM・3 コアでは、時刻の読取りは 1 コア 約 80 万回/秒、3 コア 約 220 万回/秒（x2.5〜2.9）だった。
  約 45 万回の読取りの間にロックを取ったのは、割込みの 約 900 回だけ。
  yield は 1 コア 約 57 万回/秒、3 コア 約 150 万回/秒（x2.3〜3.3）で、混んだときのロックの待ちは平均 150〜200 サイクルだった。
  起動からの統計では、取得のうち 7〜10% が待たされ、平均の保持は 約 4,000 サイクルだった（最大の待ちは、起動時に AP が BSP の起動処理を待つ分）。
  IPC など他の syscall はビッグカーネルロックのまま。Linux との比較は未評価。
- PR-10 の 2 段目（ロックを持つ時間の短縮）：ユーザへ戻る経路で、ロックの内側では次に動かすスレッドと、CR3 に書く値（PCID の選択）・
  分岐予測を捨てるか・タイマの時刻・再スケジュールを頼むコアを決めるだけにし、CR3・IBPB と RSB の埋め直し・FS ベース・CET の MSR・
  TSC デッドライン・IPI の ICR への書込みはロックを放した後に行う（仮想マシンではどれも VM exit になり得る。TSC デッドラインは入れ子の KVM で 1 回 9,000〜20,000 サイクル）。
  ロックを放した後に触れるのは、このコアの MSR・Local APIC と、このコアの current になったスレッドの TCB だけ。他のコアがそのスレッドを消すときは
  退避の要求（REQ_EVICT）を送って処理を待つので、割込みを止めたままユーザへ戻るまで TCB は残る（`verify/tla/KuraSmpSync.tla` の ExitReadsLive で検査）。
  FPU の退避（前の持ち主の TCB へ書く）はロックの内側に残した。あわせて、そのコアに同じか高い優先度の実行可能なスレッドがない yield は、
  ロックを取らずにそのまま戻る（実行可能キューに入れたコアは必ず IPI を送るので、古い値を読んでも戻った直後に選び直される）。
  TCG（手元、3 コア）では、起動からの平均の保持が 29,000〜35,000 サイクルから 23,400 サイクルに減り、混んだ取得の割合が 15〜20% から 11% に下がった。
  ほかに動かすスレッドのないコアの yield は、ほぼすべてロックなしで処理される（`KTEST: PERF PR-10 yield with nothing else to run`）。

## 詳細設計書との違い

| 項目 | 設計書 | この実装 | 理由 |
|---|---|---|---|
| Linux の syscall の捕捉 | 互換レイヤが syscall 命令を捕捉する | カーネルはスレッドごとの「外部 ABI」の印（TCB の SetForeignAbi）を見て、その syscall を解釈せずに全引数付きのフォールト（L_FAULT_SYSCALL）として同じアドレス空間の互換レイヤのスレッドへ送り、返信の MR0 を戻り値にする | カーネルに Linux 固有のコードを置かずに捕捉できる |
| ブロックサーバ | ファイルサーバ → ブロックサーバ（暗号化・整合性検証）→ ディスクドライバ | 設計どおり。暗号は ChaCha20（AES-NI を使わず、定数時間で書ける）、改ざん検知はブロックごとの HMAC-SHA256 とメタデータのハッシュの一覧（2 段の木）。データはそれぞれの DMA 用メモリを共有して運ぶ | ブロックの入替え・個々のブロックの差戻しも検知できる |
| CET | シャドースタック・IBT（SR-05） | カーネルは IBT だけ、シャドースタックはユーザのスレッドだけ（Linux と同じ）。有効にするのは root task が ELF の GNU property を見て、スレッドの開始前に行う | カーネルのシャドースタックは、割込みのネスト・コンテキスト切替えのたびに SSP とトークンを扱う必要があり、スタックの切替えの多いこのカーネルでは利点に比べて複雑。開始後に有効にすると、それまでの戻りアドレスがシャドースタックになく #CP になる |
| 鍵用のメモリ | 秘密鍵用の専用領域（SR-10） | 起動時に 2 MiB を写像から外し、鍵用の Untyped として root task に渡す。鍵用の Frame は複製・DMA・物理アドレス・実行・IPC バッファを禁じ、移動だけを許す。作るときと解放するときに 0 で埋める | 2 MiB にしたのは写像の 2 MiB ページを分割せずに 1 枚消すため。カーネルオブジェクトを置けないのは、カーネルが写像を通して読み書きできないため。複製を禁じるのは、マップが同時に 1 か所になり、最後のケイパビリティ＝その Frame の持ち主になるため |
| ディスクの鍵 | （記載なし。SR-07 は TPM） | 機械の秘密は TPM の NV に封印する。初回の起動でブートローダが ESP の `\kura\machine.key`（なければ TPM の乱数）を封印し、以後は TPM から取り出して ESP のファイルは使わない（消してよい）。取り出した鍵はカーネルが鍵用のメモリの Frame に置き（root task は中身を読めない）、鍵管理サーバだけに読取専用でマップされ、鍵管理サーバが HMAC でストレージの鍵を導き、badge で許したブロックサーバだけに渡す。TPM がなければ ESP のファイルを使う | 封印は TPM の「鍵オブジェクト＋Unseal」ではなく NV（PolicyRead）にした：保存する場所が要らず、PCR 8 を閉じれば同じ起動の中でも二度と読めない |
| TPM の使い方 | TPM（SR-07） | ブートローダは UEFI の TCG2 プロトコル、起動後は TPM サーバ（`servers/tpm`、TIS の locality 0 のレジスタ 4 KiB だけを root task から受け取る）。PCR 8 はブートローダが最後に「終わり」を記録するため、封印した鍵はカーネル以降の誰も（TPM サーバも）読めない（起動時に TPM サーバが確かめる）。所有者・ロックアウトの認可は機械の秘密から導いた値で、Kura の NV を作る・消す・書くのはブートローダだけ（版の記録は誰でも読める）。ブートローダは再現可能にビルドする（`/Brepro`）。更新は今のブートローダがイベントログから新しい PCR 4 を予測して封印し直す（置き場 A・B を交互に） | 鍵を扱うのを起動の最初の段階だけにする。PolicyAuthorize（署名したポリシー）ではなく予測にしたのは、TPM に ECDSA / RSA の検証用の鍵を持ち込まずに済み、ファームウェアの実際のイベントの並びをそのまま使えるため。鍵管理サーバも機械の秘密を持つので、所有者の認可を導ける（信頼の範囲は同じ） |
| ディスク全体の差戻し | （記載なし） | ヘッダ（HMAC で保護）に TPM の NV カウンタの値を書く。コミットではヘッダに「進めた後の値」を書き、元の位置への書込みの後に TPM のカウンタを進める。起動時にヘッダの値が TPM の値か 1 つ先でなければ拒む | 途中で止まっても誤検知しない。TPM の NV への書込みはコミットごと（実機の TPM では書込み回数の上限に注意） |
| 書込みの一貫性 | （記載なし） | ファイルサーバの 1 つの操作 = ブロックサーバの 1 つのトランザクション（最大 40 ブロック。超えれば分かれる）。物理ブロック（データ・メタデータ・一覧・ヘッダ）をジャーナルに書き、Flush、HMAC 付きのコミットの記録、Flush、元の位置へ書く。起動時に確定済みなら書き直す | メタデータのジャーナルではなく、ブロック単位の物理ジャーナル（簡単で、暗号化のメタデータも同時に守れる） |
| ソケットのデータ | 共有リング | アプリとネットワークサーバの間は、ポリシーで許したアプリだけ共有リング（TCP の送受信バッファそのもの、IPC は NET_RING_KICK の知らせだけ）。Linux 互換レイヤ（httpd・nginx）の TCP のソケットもリングで運び、read・write・sendfile はアプリのバッファとリングの間で直接写し、epoll などの状態は制御ページを読むだけ（IPC なし）。UDP のソケットもリングに結び付けられ、データ領域はデータグラムの記録（22 バイトの見出し（長さ・宛先または送信元のアドレスとポート）とデータ）の列になる。受け取りは記録を読むだけ（IPC なし）、送るときは記録を書いて NET_RING_KICK で知らせ、そろった記録がまとめて送られる。Linux 互換レイヤの UDP のソケットも bind したときにリングに結び付ける。リングがない・尽きたとき、ループバックの接続は IPC バッファ（1 回 928 バイトまで）。ドライバとネットワークサーバの間は、ドライバの DMA 用メモリを共有し、IPC では番号と長さだけを渡す | リングが尽きたときは IPC バッファ |
| ドライバとネットワークサーバ | ネットドライバへの Endpoint | 呼ぶのはいつもドライバ（受信の受け渡し・送信の引取り）。ネットワークサーバは送るものができたらドライバの Notification を signal するだけで、ドライバを待たない | 互いに Call しあう行き詰まりを作らない |
| デバイスの割込み | （記載なし。SR-03 は DMA のみ） | VT-d・AMD-Vi の割込みの再マップ。ベクタの IRQHandler は root task が持ち続けてサーバには複製を渡し、MSI-X の表には root task がカーネルに作らせた項目を指すアドレスとデータ（VT-d は再マップ形式のアドレス、AMD-Vi はデータに表の番号）を書かせる。IOAPIC は使わないので、VT-d の互換形式の割込みはすべて拒否する。AMD-Vi の項目の番号は全デバイスで重ならないように配る | ドライバを非特権にしても、デバイスの MSI（MSI-X の表の書換え・0xFEEx_xxxx への DMA）で他のデバイスのベクタやコア間割込みを偽れないようにする |
| DMA | IOSpace に MapDMA（ドライバが DMA 範囲を設定する） | root task が IOSpace を作ってデバイスに割り当て（IOSpace の Assign、制御用の IOSpace で）、ドライバの DMA 用メモリを MapDMA してから IOVA をドライバに渡す。ドライバ自身は IOSpace を持たない。IOMMU がなければ物理アドレス（Frame の GetAddress）に戻し、警告を出す | ドライバが DMA の範囲を広げられないようにする（権限を最小にする）。DMA 用メモリは root task が持ち続け、再起動しても同じマップのまま |
| IOSpace の大きさ | （記載なし） | 16 KiB（第 2 段の表 4 枚）。IOVA は 0〜2 MiB（4 KiB のページ 512 枚）、0 番地は使わない | 表の割当てを IOSpace の retype だけで済ませる（カーネルは動的に確保しない）。virtio はリングのアドレス 0 を「未設定」とみなす |
| IOSpace の割当て | ケイパビリティの word1 が PCI の番号 | 未割当ての IOSpace を Untyped から retype し、制御用の IOSpace（root の SLOT_IO_SPACE）の Assign で送信元の番号（バス:デバイス.機能、16 本のバスまで）に結び付ける。元のケイパビリティを消すとコンテキストを消し、そのデバイスの DMA は再び拒否される | 番号を決める権限を root task だけに置く |
| PCI の構成空間 | （記載なし） | root task だけが ECAM を触り、BAR の大きさを測ってその範囲のデバイス Untyped から Frame を切り出す。ドライバには構成空間の写しを渡す | ドライバが BAR を通常メモリに向けて DMA の制限を破ることを防ぐ |
| デバイス領域の Untyped | PCI の MMIO 窓 | メモリマップの RAM 以外の物理アドレス全体（4 GiB 未満の窓と、64 ビットの窓）。デバイス Untyped はより小さいデバイス Untyped に分けられる | 64 ビットの BAR（OVMF は virtio の BAR を 0xC0_0000_0000 に置く）を扱うため |
| Linux のシグナルの配送 | （記載なし） | 互換レイヤが、syscall を終えて戻るとき・待っている syscall（futex・sleep・read・poll など）を EINTR で終えるとき・例外のときに、スレッドのレジスタを読んでユーザのスタックに rt_sigframe（ucontext・siginfo・FPU の状態）を作り、ハンドラへ向ける。rt_sigreturn で戻す。syscall をせずに計算し続けるスレッドは、カーネルの `L_TCB_INTERRUPT` で止める：カーネルはそのスレッドが次にユーザへ戻る直前（タイマ割込みの後、別のコアで動いていれば再スケジュールの IPI の後）に `L_FAULT_INTERRUPT` のフォールトとして互換レイヤへ送るので、互換レイヤは syscall のときと同じ道筋でハンドラへ向ける。FPU・SSE・AVX の状態は `L_TCB_READ_FPU`・`L_TCB_WRITE_FPU`（止まっているスレッドだけ。MXCSR の予約ビットはカーネルが落とす。MR0 = 0 で FXSAVE の 512 バイト、1・2 で AVX の拡張状態）でフレームに保存して mcontext の fpregs から指し（カーネルが AVX を有効にしていれば Linux と同じ XSAVE の形：64 バイト境界・832 バイト、sw_reserved の fpx_sw_bytes、XSAVE のヘッダ、YMM の上位、末尾の FP_XSTATE_MAGIC2、uc_flags の UC_FP_XSTATE。rt_sigreturn は magic を確かめてから AVX の状態を戻し、なければ AVX は初期状態）、ハンドラは初期状態の FPU で始まり（Linux と同じ）、rt_sigreturn で戻す。停止のシグナル（SIGSTOP など）は無視、SIGPIPE は送らない（EPIPE だけ） | 走っているスレッドを外から止めてレジスタを書き換えると、送信中の syscall と競合するため、止めるのはカーネルのフォールトの道筋に任せる（止まったスレッドは必ずフォールトとして届き、互換レイヤは 1 つずつ扱う） |
| KPTI | （記載なし。SR-06 は要件のみ） | VSpace は 8 KiB（カーネル用とユーザ用の最上位の表）。入口で CR3 のビット 12 を落とし、出口で立てる。CPU の入口の領域は固定の仮想アドレス（0xFFFF_FE00_0000_0000）で、コアごとに入口のページ（GDT・TSS・トランポリンのスタック・退避用の欄）・カーネル専用の非公開のページ（GS + 4 KiB）・IST のスタック。出口の最後の数語はトランポリンのスタックか入口のページに移してから表を切り替える。PCID を使うコアでは、入口・出口で CR3 のビット 11（ユーザ用の PCID）も切り替え、ビット 63（TLB を消さない）を立てる（入口のページの +16・+24 の値を足す。ユーザ用の PCID の TLB を消すときは出口で +24 を 0 にする） | Linux と同じ考え方を最小の形で。PCID はコアごとに 6 つを貸す方式（Linux と同じ）で、VSpace ごとの世代を比べて古い項目を消す。INVPCID は使わない（ユーザ用の PCID は出口で CR3 を消す形で書けば足りる） |
| SMP の同期 | （記載なし） | 他のコアへの TLB の消去・スレッドからの退避の要求は、相手がロック待ちの間にも処理し、要求元はロックを持ったまま完了を待つ | ロックを持ったまま他のコアを待っても行き詰まらない（TLA+ の KuraSmpSync で検査） |
| CDT の下位ビット | prev の bit0 revocable、next の bit0 first_badged | prev・next の下位 5 ビットずつに CDT 上の深さ（10 ビット） | 深さがあれば子孫の範囲が「直後の、深さが大きい並び」で決まり、revoke と検証（cdt_insert_remove）が単純になる。追加メモリなしは同じ |
| 子孫のある Delete | （記載なし） | RevokeFirst を返す | 「最後の参照」の判定を局所的にし、ゾンビ状態を作らない |
| Frame Map の権限 | すべて Write | R は Read、RW は Write、RX は Execute | 読取専用で渡した Frame を受け手がマップできるようにする（基本設計書 5.4） |
| ケイパビリティの転送 | 最大 3 | 1 通に 1 つ | 受信スロットの指定が1つのため |
| NBRecv で相手がいない | 即復帰 | Timeout を返して即復帰 | 戻り値で区別するため |
| 監査イベント | カーネルが発行 | カーネルは 1 ページのリングに書き、監査サーバが読む | カーネルからユーザ空間への IPC を作らない |
| 監査ログの保存 | （記載なし） | 監査サーバが 128 バイトの記録をメモリにため（最大 256 件）、32 件たまるか 0.5 秒たつとファイルサーバへ書く（Call はタイムアウト付き）。ファイルは `/data/audit/<最初の通し番号の 16 桁の 16 進>.log` | ファイルサーバの書込みは 1 回ごとに同期するため、まとめて回数を減らす。監査サーバがファイルサーバを待って固まらないようにする |
| サーバ間のデータ | 共有 Frame（リング） | 小さなデータは IPC バッファ（最大 928 バイト）。パケットは共有 Frame（policy の `dma_kib` と `kind = "shared"`）、ソケットのデータは共有リング（`kind = "ring"`） | 試作版の簡略化 |
| TCP の再送 | （記載なし） | RFC 6298 の再送タイマ（初期値 1 秒、最小 200 ms、最大 30 秒、10 回で打切り）・NewReno・SACK。ソケットのバッファは送受信とも 32 KiB（ウィンドウスケール 2） | ネットワークサーバのメモリ（root task が渡すフレームの数）に合わせた大きさ |
| 鍵管理の Sign | 署名 | Ed25519（RFC 8032、`KEYS_SIGN`）。公開鍵は `KEYS_PUBLIC_KEY` で得られる。HMAC-SHA256 は `KEYS_MAC` に分けた | 署名の鍵は機械の秘密から鍵ごとに導く（再起動しても公開鍵が変わらない）。乱数を使わない決定的な署名にして、乱数源の偏りで秘密鍵が漏れる危険をなくす |

## 今後の作業

ロックのさらなる細分化（PR-10：IPC・割込みの経路をオブジェクトごとのロックへ。今はロックを持つ時間を短くし、時刻の読取りと yield をロックの外に出したところまで）、ノードをまたぐ移動での Linux 以外のサーバのメモリ・ページテーブルの移動と、使われ方を見て自動で移すこと（Linux の NUMA balancing にあたるもの）、AMD-Vi の 128 ビットの割込みの項目（x2APIC で APIC ID が 255 を超えるコアへの割込み）、
NIC の受信キューごとのスレッドで並列に処理すること（RSS で振り分けた後も、ドライバとネットワークサーバはそれぞれ 1 本のスレッド）・virtio-net のマルチキュー、
Linux 互換（AVX-512 の状態（XSAVE の領域が TCB に収まらないため有効にしていない））、実機（入れ子でない仮想化を含む）での性能測定と、システムコール・IPC の経路の短縮（PR-01〜PR-03 は GitHub Actions の KVM で未達）。

## 履歴

v0.1 は [TakayukiOshima/tsurugi](https://github.com/TakayukiOshima/tsurugi) の `kura/` で開発し（TakayukiOshima/tsurugi#4）、履歴ごとこのリポジトリに移した。
言語側の変更（Tsurugi の `static`・インラインアセンブリ・アトミック操作・`std = "core"`・`[target]`）は tsurugi リポジトリにある。
