------------------------- MODULE KuraIpcTimeout -------------------------
(* タイムアウト付き IPC の仕様（詳細設計書 5.5、検証項目 ipc_timeout）。
   スレッドが Endpoint で期限付きの受信待ちに入り、送信者が来るか期限が来るかで起きる。
   期限切れのスレッドだけが Timeout で起き、待ち行列とタイムアウト待ち行列の両方から外れることを確かめる。 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Threads, MaxTime

VARIABLES now, state, deadline, epq, result

vars == <<now, state, deadline, epq, result>>

InQueue(t) == \E i \in 1..Len(epq) : epq[i] = t
Remove(s, t) == SelectSeq(s, LAMBDA x : x # t)

Init ==
  /\ now = 0
  /\ state = [t \in Threads |-> "Ready"]
  /\ deadline = [t \in Threads |-> 0]
  /\ epq = << >>
  /\ result = [t \in Threads |-> "None"]

\* 期限付き（d > 0）または無期限（d = 0）で受信待ちに入る
Recv(t, d) ==
  /\ state[t] = "Ready"
  /\ state' = [state EXCEPT ![t] = "BlockedRecv"]
  /\ deadline' = [deadline EXCEPT ![t] = IF d = 0 THEN 0 ELSE now + d]
  /\ epq' = Append(epq, t)
  /\ result' = [result EXCEPT ![t] = "None"]
  /\ UNCHANGED now

\* 送信者が来たら先頭の受信者に渡す（タイムアウト待ちから外し、期限を 0 に戻す）
Send ==
  /\ Len(epq) > 0
  /\ LET t == Head(epq) IN
       /\ state' = [state EXCEPT ![t] = "Ready"]
       /\ deadline' = [deadline EXCEPT ![t] = 0]
       /\ result' = [result EXCEPT ![t] = "Ok"]
       /\ epq' = Tail(epq)
  /\ UNCHANGED now

\* 時刻が進み、期限の来たスレッドを Timeout で起こす（expire_timeouts）
Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ LET due == {t \in Threads : state[t] = "BlockedRecv" /\ deadline[t] # 0 /\ deadline[t] <= now + 1} IN
       /\ state' = [t \in Threads |-> IF t \in due THEN "Ready" ELSE state[t]]
       /\ result' = [t \in Threads |-> IF t \in due THEN "Timeout" ELSE result[t]]
       /\ deadline' = [t \in Threads |-> IF t \in due THEN 0 ELSE deadline[t]]
       /\ epq' = SelectSeq(epq, LAMBDA x : x \notin due)

Next == Send \/ Tick \/ \E t \in Threads, d \in 0..2 : Recv(t, d)

Spec == Init /\ [][Next]_vars

\* 待ち行列にいるのは受信待ちのスレッドだけで、受信待ちのスレッドは必ず待ち行列にいる
QueueConsistent == \A t \in Threads : InQueue(t) <=> state[t] = "BlockedRecv"
\* 待ち行列に同じスレッドは二度入らない
NoDuplicates == \A i, j \in 1..Len(epq) : i # j => epq[i] # epq[j]
\* 期限を過ぎたまま待っているスレッドはいない（期限切れは必ず起こされる）
NoOverdue == \A t \in Threads : (state[t] = "BlockedRecv" /\ deadline[t] # 0) => deadline[t] > now
\* 起きたスレッドはタイムアウト待ちに残らない
ReadyHasNoDeadline == \A t \in Threads : state[t] = "Ready" => deadline[t] = 0
=============================================================================
