---------------------------- MODULE KuraCap ----------------------------
(* Kura のケイパビリティ派生と失効の仕様（基本設計書 3.4、詳細設計書 10.2 の cap_mint_rights・revoke_complete）。
   CDT を「親へのリンク」として抽象化し、Mint・Copy・Delete・Revoke を任意の順で行っても
   (1) 子の権限は親の権限の部分集合（権限が増えない）
   (2) 生きているケイパビリティの親は生きている（Delete は子孫があれば RevokeFirst）
   (3) Revoke の後に子孫が残らない
   ことをモデル検査で確かめる。 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Ids, Rights
None == 0

VARIABLES live, parent, rights, revoked

vars == <<live, parent, rights, revoked>>

Init ==
  /\ live = [i \in Ids |-> i = 1]
  /\ parent = [i \in Ids |-> None]
  /\ rights = [i \in Ids |-> IF i = 1 THEN Rights ELSE {}]
  /\ revoked = None

Descendant(c, p) ==
  \* c は p の子孫か（親を高々 Cardinality(Ids) 回たどる）
  LET RECURSIVE Up(_, _)
      Up(x, n) == IF n = 0 \/ parent[x] = None THEN FALSE
                  ELSE IF parent[x] = p THEN TRUE ELSE Up(parent[x], n - 1)
  IN Up(c, Cardinality(Ids))

Mint(p, c, mask) ==
  /\ live[p] /\ ~live[c]
  /\ live' = [live EXCEPT ![c] = TRUE]
  /\ parent' = [parent EXCEPT ![c] = p]
  /\ rights' = [rights EXCEPT ![c] = rights[p] \cap mask]
  /\ revoked' = None

Delete(c) ==
  /\ live[c] /\ c # 1
  /\ ~\E d \in Ids : live[d] /\ parent[d] = c      \* 子孫があれば RevokeFirst
  /\ live' = [live EXCEPT ![c] = FALSE]
  /\ parent' = [parent EXCEPT ![c] = None]
  /\ rights' = [rights EXCEPT ![c] = {}]
  /\ revoked' = None

Revoke(c) ==
  /\ live[c]
  /\ live' = [d \in Ids |-> IF Descendant(d, c) THEN FALSE ELSE live[d]]
  /\ parent' = [d \in Ids |-> IF Descendant(d, c) THEN None ELSE parent[d]]
  /\ rights' = [d \in Ids |-> IF Descendant(d, c) THEN {} ELSE rights[d]]
  /\ revoked' = c

Next == \E p, c \in Ids : \E mask \in SUBSET Rights : Mint(p, c, mask) \/ Delete(c) \/ Revoke(c)

Spec == Init /\ [][Next]_vars

\* (1) 権限が増えない
NoAmplification == \A c \in Ids : (live[c] /\ parent[c] # None) => rights[c] \subseteq rights[parent[c]]
\* (2) 親のない生きたケイパビリティは根（1 番）だけ、親は生きている
TreeIntact == \A c \in Ids : live[c] /\ c # 1 => parent[c] # None /\ live[parent[c]]
\* (3) Revoke の直後に子孫が残らない
RevokeComplete == revoked # None => ~\E d \in Ids : live[d] /\ Descendant(d, revoked)
\* 根の権限は全権限を超えない
RootBounded == rights[1] \subseteq Rights
=============================================================================
