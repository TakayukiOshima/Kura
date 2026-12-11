(** * fastpath_equiv：IPC の fastpath と通常の経路（slowpath）の結果の比較

    kernel/src/syscall.tsr の Call の fastpath は、通常経路と同じ ipc.send を呼んだ後、
    direct_switch で受信側 r を実行キューから外して直ちに current にする（sched.pick_next を通さない）。
    通常経路では ipc.send が r を実行キューに入れ（sched.enqueue）、ユーザへ戻るときに sched.pick_next が
    最も高い優先度のキューの先頭を選ぶ。ここでは 1 コアの実行キュー（優先度ごとの FIFO）を表し、
    ipc.send の後の状態から先の部分について、上限を置かずに次を証明する。

    - fast_restores：入れて直ちに外すと、キューは ipc.send の前と全く同じに戻る
    - fast_is_highest：fastpath が動かす r は、実行可能なスレッドの中で最も高い優先度を持つ
      （スケジューラの仕様「最も高い優先度の実行可能なスレッドを動かす」を満たす）
    - fast_eq_slow：r と同じ優先度のスレッドがキューになければ、fastpath と slowpath の結果
      （キューと次に動くスレッド）は完全に一致する
    - fast_tie：同じ優先度のスレッドがあるときは、slowpath はその先頭 t を動かし r を末尾に置く。
      t と r の優先度は等しく、違いは同じ優先度の中の順番だけ（seL4 の fastpath と同じ扱い） *)

From Coq Require Import List Lia Arith.
Import ListNotations.

Definition NP := 256.                       (* 優先度の数（sched の ready_bitmap は 4 × 64 ビット） *)
Definition queues := nat -> list nat.       (* 優先度 → スレッドの FIFO（ready_head・ready_tail・sched_next） *)

Section Sched.
Variable pr : nat -> nat.                   (* スレッドの優先度（TCB.priority） *)

Definition upd (Q : queues) (p : nat) (l : list nat) : queues :=
  fun q => if Nat.eq_dec q p then l else Q q.

(** sched.enqueue：自分の優先度のキューの末尾に入れる *)
Definition enqueue (Q : queues) (t : nat) : queues := upd Q (pr t) (Q (pr t) ++ [t]).
(** sched.dequeue：キューから外す *)
Definition dequeue (Q : queues) (t : nat) : queues := upd Q (pr t) (remove Nat.eq_dec t (Q (pr t))).

(** sched.highest_priority：空でないキューのうち最も高い優先度（k 未満） *)
Fixpoint hp (Q : queues) (k : nat) : option nat :=
  match k with
  | 0 => None
  | S k' => match Q k' with [] => hp Q k' | _ => Some k' end
  end.

(** sched.pick_next：最も高い優先度のキューの先頭を外して返す *)
Definition pick (Q : queues) : queues * option nat :=
  match hp Q NP with
  | None => (Q, None)
  | Some p => match Q p with [] => (Q, None) | t :: rest => (upd Q p rest, Some t) end
  end.

(** direct_switch の条件：r が実行キューにあり、その優先度が最も高い優先度以上 *)
Definition fast_ok (Q1 : queues) (r : nat) : Prop :=
  match hp Q1 NP with Some p => p <= pr r | None => False end.

(** 不変条件：各キューのスレッドの優先度はそのキューの優先度に等しく、優先度は NP 未満 *)
Definition inv (Q : queues) : Prop := forall p t, In t (Q p) -> pr t = p /\ p < NP.

Definition not_queued (Q : queues) (t : nat) : Prop := forall p, ~ In t (Q p).

Lemma hp_some : forall Q k p, hp Q k = Some p ->
  p < k /\ Q p <> [] /\ forall q, p < q < k -> Q q = [].
Proof.
  induction k as [|k IH]; intros p H; simpl in *; [discriminate|].
  destruct (Q k) eqn:E.
  - apply IH in H as (H1 & H2 & H3). split; [lia|]. split; [auto|].
    intros q Hq. destruct (Nat.eq_dec q k); [subst; auto|]. apply H3. lia.
  - inversion H; subst. split; [lia|]. split; [congruence|]. intros. lia.
Qed.

Lemma hp_none : forall Q k, hp Q k = None -> forall q, q < k -> Q q = [].
Proof.
  induction k as [|k IH]; intros H q Hq; simpl in *; [lia|].
  destruct (Q k) eqn:E; [|discriminate].
  destruct (Nat.eq_dec q k); [subst; auto|]. apply IH; auto. lia.
Qed.

Lemma hp_ge : forall Q k q, q < k -> Q q <> [] -> exists p, hp Q k = Some p /\ q <= p.
Proof.
  intros Q k q Hq Hne. destruct (hp Q k) as [p|] eqn:E.
  - exists p. split; auto. apply hp_some in E as (H1 & H2 & H3).
    destruct (le_lt_dec q p); auto. exfalso. apply Hne. apply H3. lia.
  - exfalso. apply Hne. eapply hp_none; eauto.
Qed.

(** ** 入れて直ちに外すと元に戻る *)
Theorem fast_restores : forall Q r, not_queued Q r ->
  forall q, dequeue (enqueue Q r) r q = Q q.
Proof.
  intros Q r Hnq q. unfold dequeue, enqueue, upd.
  destruct (Nat.eq_dec (pr r) (pr r)); [|congruence].
  destruct (Nat.eq_dec q (pr r)); auto. subst.
  rewrite remove_app. simpl. destruct (Nat.eq_dec r r); [|congruence].
  rewrite app_nil_r. apply notin_remove. apply Hnq.
Qed.

Lemma inv_enqueue : forall Q r, inv Q -> pr r < NP -> inv (enqueue Q r).
Proof.
  intros Q r H Hr p t Ht. unfold enqueue, upd in Ht.
  destruct (Nat.eq_dec p (pr r)); auto.
  subst. apply in_app_iff in Ht as [Ht|[<-|[]]]; auto.
Qed.

(** ** fastpath が動かすスレッドは最も高い優先度を持つ *)
Theorem fast_is_highest : forall Q r, inv Q -> pr r < NP ->
  fast_ok (enqueue Q r) r ->
  forall q t, In t (enqueue Q r q) -> pr t <= pr r.
Proof.
  intros Q r Hinv Hr Hok q t Ht. unfold fast_ok in Hok.
  destruct (hp (enqueue Q r) NP) as [p|] eqn:E; [|contradiction].
  pose proof (inv_enqueue Q r Hinv Hr q t Ht) as [Hpt Hq].
  destruct (hp_ge (enqueue Q r) NP q Hq) as [p' [E' Hle]].
  { intro N. rewrite N in Ht. inversion Ht. }
  rewrite E in E'. inversion E'; subst. lia.
Qed.

Lemma enqueue_at : forall Q r, enqueue Q r (pr r) = Q (pr r) ++ [r].
Proof. intros. unfold enqueue, upd. destruct (Nat.eq_dec (pr r) (pr r)); congruence. Qed.

Lemma fast_hp : forall Q r, pr r < NP -> fast_ok (enqueue Q r) r -> hp (enqueue Q r) NP = Some (pr r).
Proof.
  intros Q r Hr Hok. unfold fast_ok in Hok.
  destruct (hp (enqueue Q r) NP) as [p|] eqn:E; [|contradiction].
  destruct (hp_ge (enqueue Q r) NP (pr r) Hr) as [p' [E' Hle]].
  { rewrite enqueue_at. destruct (Q (pr r)); discriminate. }
  rewrite E in E'. inversion E'; subst. f_equal. lia.
Qed.

(** ** 同じ優先度のスレッドがなければ fastpath と slowpath は一致する *)
Theorem fast_eq_slow : forall Q r, pr r < NP -> Q (pr r) = [] ->
  fast_ok (enqueue Q r) r ->
  snd (pick (enqueue Q r)) = Some r /\
  forall q, fst (pick (enqueue Q r)) q = dequeue (enqueue Q r) r q.
Proof.
  intros Q r Hr Hempty Hok. unfold pick. rewrite fast_hp by auto. rewrite enqueue_at, Hempty. simpl.
  split; auto. intro q. unfold dequeue, enqueue, upd.
  destruct (Nat.eq_dec q (pr r)) as [->|Hne]; destruct (Nat.eq_dec (pr r) (pr r)); try congruence.
  rewrite Hempty. simpl. destruct (Nat.eq_dec r r); congruence.
Qed.

(** fast_eq_slow と fast_restores を合わせると、slowpath の結果のキューも ipc.send の前と同じ *)
Corollary slow_restores_when_alone : forall Q r, pr r < NP -> Q (pr r) = [] -> not_queued Q r ->
  fast_ok (enqueue Q r) r -> forall q, fst (pick (enqueue Q r)) q = Q q.
Proof.
  intros Q r Hr He Hnq Hok q. destruct (fast_eq_slow Q r Hr He Hok) as [_ H]. rewrite H.
  apply fast_restores; auto.
Qed.

(** ** 同じ優先度のスレッドがあるときの違い *)
Theorem fast_tie : forall Q r t rest, inv Q -> pr r < NP -> Q (pr r) = t :: rest ->
  fast_ok (enqueue Q r) r ->
  pick (enqueue Q r) = (upd (enqueue Q r) (pr r) (rest ++ [r]), Some t) /\ pr t = pr r.
Proof.
  intros Q r t rest Hinv Hr Hq Hok. unfold pick. rewrite fast_hp by auto. rewrite enqueue_at, Hq. simpl.
  split; auto. apply (Hinv (pr r) t). rewrite Hq. left. auto.
Qed.

End Sched.
