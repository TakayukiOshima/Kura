---------------------------- MODULE KuraSmpSync ----------------------------
(* SMP の同期（kernel/src/arch/smp.tsr）の仕様：ビッグカーネルロックと、他のコアへの「スレッドから離れて」（REQ_EVICT）の要求。
   要求元はロックを持ったまま相手の処理を待ち、相手はロック待ちで回っている間に要求を処理する（service）。
   次を確かめる：
   (1) 行き詰まらない（TLC の deadlock 検査）
   (2) スレッドの TCB を解放した後に、どのコアもそのスレッドをユーザモードで動かさない・入口でレジスタを書き込まない *)
EXTENDS Naturals, FiniteSets

CONSTANTS Cores, Threads
None == "none"

VARIABLES pc, lock, cur, req, freed, waitfor, victim

vars == <<pc, lock, cur, req, freed, waitfor, victim>>

Init ==
  /\ pc = [c \in Cores |-> "idle"]
  /\ lock = None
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
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim>>

\* アイドル中の割込み
Wake(c) ==
  /\ pc[c] = "idle"
  /\ pc' = [pc EXCEPT ![c] = "spin"]
  /\ UNCHANGED <<lock, cur, req, freed, waitfor, victim>>

\* ロック待ちの間に要求を処理する（service）：退避先へ切り替える
Service(c) ==
  /\ pc[c] = "spin" /\ req[c]
  /\ cur' = [cur EXCEPT ![c] = None]
  /\ req' = [req EXCEPT ![c] = FALSE]
  /\ UNCHANGED <<pc, lock, freed, waitfor, victim>>

Acquire(c) ==
  /\ pc[c] = "spin" /\ lock = None
  /\ lock' = c
  /\ pc' = [pc EXCEPT ![c] = "kernel"]
  /\ UNCHANGED <<cur, req, freed, waitfor, victim>>

\* スレッド t を破棄する：他のコアで動いていれば、そのコアに要求を送って待つ（cnode.suspend → smp.remote_sync）
Destroy(c, t) ==
  /\ pc[c] = "kernel" /\ lock = c /\ t \notin freed
  /\ IF \E d \in Cores : d # c /\ cur[d] = t
     THEN \E d \in Cores : d # c /\ cur[d] = t /\
            /\ req' = [req EXCEPT ![d] = TRUE]
            /\ waitfor' = [waitfor EXCEPT ![c] = d]
            /\ victim' = [victim EXCEPT ![c] = t]
            /\ pc' = [pc EXCEPT ![c] = "wait"]
            /\ UNCHANGED <<lock, cur, freed>>
     ELSE /\ freed' = freed \cup {t}
          \* 自分のコアの現在のスレッドだけを外せる（他のコアのレジスタは変えられない）
          /\ cur' = [cur EXCEPT ![c] = IF cur[c] = t THEN None ELSE cur[c]]
          /\ UNCHANGED <<pc, lock, req, waitfor, victim>>

\* 相手が処理し終えたら解放する
Finish(c) ==
  /\ pc[c] = "wait" /\ ~req[waitfor[c]]
  /\ freed' = freed \cup {victim[c]}
  /\ pc' = [pc EXCEPT ![c] = "kernel"]
  /\ waitfor' = [waitfor EXCEPT ![c] = None]
  /\ victim' = [victim EXCEPT ![c] = None]
  /\ UNCHANGED <<lock, cur, req>>

\* ユーザへ戻る：解放されていない、他で動いていないスレッドを選ぶ（いなければアイドル）
Return(c) ==
  /\ pc[c] = "kernel" /\ lock = c
  /\ lock' = None
  /\ \/ \E t \in Threads :
          /\ t \notin freed /\ Running(t) \subseteq {c}
          /\ cur' = [cur EXCEPT ![c] = t]
          /\ pc' = [pc EXCEPT ![c] = "user"]
     \/ /\ cur' = [cur EXCEPT ![c] = None]
        /\ pc' = [pc EXCEPT ![c] = "idle"]
  /\ UNCHANGED <<req, freed, waitfor, victim>>

Next == \E c \in Cores : Enter(c) \/ Wake(c) \/ Service(c) \/ Acquire(c) \/ Finish(c) \/ Return(c) \/ \E t \in Threads : Destroy(c, t)

Spec == Init /\ [][Next]_vars

\* 解放したスレッドをユーザモードで動かしているコアはない
NoUseAfterFree == \A c \in Cores : (pc[c] \in {"user", "spin"} /\ cur[c] # None) => cur[c] \notin freed \/ req[c]
\* 入口（user → spin）でレジスタを書く先は解放されていない
EntryWritesLive == \A c \in Cores : pc[c] = "user" => cur[c] = None \/ cur[c] \notin freed
\* ロックを持つのは 1 コアだけ
MutualExclusion == \A c, d \in Cores : (pc[c] \in {"kernel", "wait"} /\ pc[d] \in {"kernel", "wait"}) => c = d
=============================================================================
