---------------------------- MODULE KuraSmpSync ----------------------------
(* SMP の同期（kernel/src/arch/smp.tsr）の仕様：ビッグカーネルロック（チケットロック）と、他のコアへの「スレッドから離れて」
   （REQ_EVICT）の要求、ロックを取らない syscall（syscall.tsr の fast_syscall、PR-10）。
   要求元はロックを持ったまま相手の処理を待ち、相手はロック待ちで回っている間に要求を処理する（service）。
   ロックを取らない syscall は割込みを止めたまま、呼んだスレッドの TCB（context）だけを書いてユーザへ戻る。
   ユーザへ戻るときは、次のスレッドを選んで cur に記録したところでロックを放し、その後で割込みを止めたまま
   CR3・FS・CET・タイマの書込み（そのスレッドの TCB を読む）を行ってからユーザモードへ入る（exit、syscall.tsr の kura_prepare_return）。
   次を確かめる：
   (1) 行き詰まらない（TLC の deadlock 検査）
   (2) スレッドの TCB を解放した後に、どのコアもそのスレッドをユーザモードで動かさない・入口でレジスタを書き込まない・
       ロックを取らない syscall で TCB を書かない・ロックを放した後の出口の処理で TCB を読まない
   (3) ロックは 1 コアだけが持ち、ロックを待つコアはいずれ取れる（チケットロック。弱い公平性の下で） *)
EXTENDS Naturals, FiniteSets

CONSTANTS Cores, Threads
None == "none"

\* チケットの番号は K で割った余り（同時に待てるのはコアの数まで）
K == Cardinality(Cores) + 1

VARIABLES pc, lock, cur, req, freed, waitfor, victim, next, owner, ticket

vars == <<pc, lock, cur, req, freed, waitfor, victim, next, owner, ticket>>

Init ==
  /\ pc = [c \in Cores |-> "idle"]
  /\ lock = None
  /\ next = 0
  /\ owner = 0
  /\ ticket = [c \in Cores |-> 0]
  /\ cur = [c \in Cores |-> None]
  /\ req = [c \in Cores |-> FALSE]
  /\ freed = {}
  /\ waitfor = [c \in Cores |-> None]
  /\ victim = [c \in Cores |-> None]

Running(t) == {c \in Cores : cur[c] = t}

\* ユーザモードから入る（syscall・割込み・IPI）：入口がレジスタを cur の TCB に書く
Enter(c) ==
  /\ pc[c] = "user"
  /\ pc' = [pc EXCEPT ![c] = "spin"]
  /\ ticket' = [ticket EXCEPT ![c] = next]
  /\ next' = (next + 1) % K
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim, owner>>

\* ロックを取らない syscall（時刻の読取り）：割込みを止めたまま、cur の TCB の context だけを書く。要求はユーザへ戻った後に処理する
\* 要求（IPI）が届いていれば、ユーザへ戻った直後（次の命令の前）に割込みで入るので、次の syscall は出せない
FastEnter(c) ==
  /\ pc[c] = "user" /\ cur[c] # None /\ ~req[c]
  /\ pc' = [pc EXCEPT ![c] = "fast"]
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim, next, owner, ticket>>

FastReturn(c) ==
  /\ pc[c] = "fast"
  /\ pc' = [pc EXCEPT ![c] = "user"]
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim, next, owner, ticket>>

\* アイドル中の割込み
Wake(c) ==
  /\ pc[c] = "idle"
  /\ pc' = [pc EXCEPT ![c] = "spin"]
  /\ ticket' = [ticket EXCEPT ![c] = next]
  /\ next' = (next + 1) % K
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim, owner>>

\* ロック待ちの間に要求を処理する（service）：退避先へ切り替える
Service(c) ==
  /\ pc[c] = "spin" /\ req[c]
  /\ cur' = [cur EXCEPT ![c] = None]
  /\ req' = [req EXCEPT ![c] = FALSE]
  /\ UNCHANGED <<pc, lock, freed, waitfor, victim, next, owner, ticket>>

\* 自分の番号が来たら取る（lock はモデルの上での持ち主の記録。実装は OWNER だけ）
Acquire(c) ==
  /\ pc[c] = "spin" /\ owner = ticket[c]
  /\ lock' = c
  /\ pc' = [pc EXCEPT ![c] = "kernel"]
  /\ UNCHANGED <<cur, req, freed, waitfor, victim, next, owner, ticket>>

\* スレッド t を破棄する：他のコアで動いていれば、そのコアに要求を送って待つ（cnode.suspend → smp.remote_sync）
Destroy(c, t) ==
  /\ pc[c] = "kernel" /\ lock = c /\ t \notin freed
  /\ IF \E d \in Cores : d # c /\ cur[d] = t
     THEN \E d \in Cores : d # c /\ cur[d] = t /\
            /\ req' = [req EXCEPT ![d] = TRUE]
            /\ waitfor' = [waitfor EXCEPT ![c] = d]
            /\ victim' = [victim EXCEPT ![c] = t]
            /\ pc' = [pc EXCEPT ![c] = "wait"]
            /\ UNCHANGED <<lock, cur, freed, next, owner, ticket>>
     ELSE /\ freed' = freed \cup {t}
          \* 自分のコアの現在のスレッドだけを外せる（他のコアのレジスタは変えられない）
          /\ cur' = [cur EXCEPT ![c] = IF cur[c] = t THEN None ELSE cur[c]]
          /\ UNCHANGED <<pc, lock, req, waitfor, victim, next, owner, ticket>>

\* 相手が処理し終えたら解放する
Finish(c) ==
  /\ pc[c] = "wait" /\ ~req[waitfor[c]]
  /\ freed' = freed \cup {victim[c]}
  /\ pc' = [pc EXCEPT ![c] = "kernel"]
  /\ waitfor' = [waitfor EXCEPT ![c] = None]
  /\ victim' = [victim EXCEPT ![c] = None]
  /\ UNCHANGED <<lock, cur, req, next, owner, ticket>>

\* ユーザへ戻る：解放されていない、他で動いていないスレッドを選ぶ（いなければアイドル）
Return(c) ==
  /\ pc[c] = "kernel" /\ lock = c
  /\ lock' = None
  /\ owner' = (owner + 1) % K
  /\ \/ \E t \in Threads :
          /\ t \notin freed /\ Running(t) \subseteq {c}
          /\ cur' = [cur EXCEPT ![c] = t]
          /\ pc' = [pc EXCEPT ![c] = "exit"]
     \/ /\ cur' = [cur EXCEPT ![c] = None]
        /\ pc' = [pc EXCEPT ![c] = "idle"]
  /\ UNCHANGED <<req, freed, waitfor, victim, next, ticket>>

\* ロックを放した後の出口の処理（割込みは止めたまま。要求はユーザへ戻った直後に入口で処理する）を終えてユーザモードへ
ExitDone(c) ==
  /\ pc[c] = "exit"
  /\ pc' = [pc EXCEPT ![c] = "user"]
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim, next, owner, ticket>>

CoreStep(c) == Enter(c) \/ Wake(c) \/ Service(c) \/ Acquire(c) \/ Finish(c) \/ Return(c) \/ ExitDone(c) \/ FastEnter(c) \/ FastReturn(c)
Next == \E c \in Cores : CoreStep(c) \/ \E t \in Threads : Destroy(c, t)

Spec == Init /\ [][Next]_vars
\* 公平性：ロックを持つコアはいずれ放し、待つコア・処理中のコアは止まらない（ユーザモードに留まり続けるのは許す）
\* 要求の IPI が届いたユーザモードのコアは、必ず割込みで入る
Fairness == \A c \in Cores : /\ WF_vars(Acquire(c)) /\ WF_vars(Service(c)) /\ WF_vars(Finish(c)) /\ WF_vars(Return(c)) /\ WF_vars(ExitDone(c)) /\ WF_vars(FastReturn(c))
                             /\ WF_vars(req[c] /\ Enter(c))
FairSpec == Spec /\ Fairness

\* 解放したスレッドをユーザモードで動かしているコアはない
NoUseAfterFree == \A c \in Cores : (pc[c] \in {"user", "spin"} /\ cur[c] # None) => cur[c] \notin freed \/ req[c]
\* ロックを取らない syscall が書く TCB は解放されていない
FastWritesLive == \A c \in Cores : pc[c] = "fast" => cur[c] # None /\ cur[c] \notin freed
\* ロックを放した後の出口の処理が読む TCB は解放されていない
ExitReadsLive == \A c \in Cores : pc[c] = "exit" => cur[c] # None /\ cur[c] \notin freed
\* 入口（user → spin）でレジスタを書く先は解放されていない
EntryWritesLive == \A c \in Cores : pc[c] = "user" => cur[c] = None \/ cur[c] \notin freed
\* ロックを持つのは 1 コアだけ
MutualExclusion == \A c, d \in Cores : (pc[c] \in {"kernel", "wait"} /\ pc[d] \in {"kernel", "wait"}) => c = d
\* 待っているコアの番号はどれも違う（番号が一周して重ならない）
TicketsDistinct == \A c, d \in Cores : (c # d /\ pc[c] \in {"spin", "kernel", "wait"} /\ pc[d] \in {"spin", "kernel", "wait"}) => ticket[c] # ticket[d]
\* ロックを待つコアはいずれ取る（チケットロックは待ち続けるコアを作らない）
NoStarvation == \A c \in Cores : (pc[c] = "spin") ~> (pc[c] = "kernel")
=============================================================================
