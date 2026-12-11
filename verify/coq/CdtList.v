(** * CDT の列としての性質（kernel/src/object/cdt.tsr、cnode.tsr の revoke）

    CDT は CTE を深さ優先順に並べた双方向リストで、各 CTE が深さを持つ。ここではリストを
    （id, 深さ）の列として表し、要素数に上限を置かずに次を証明する（Z3 の有限モデル
    cdt_insert_remove・revoke_complete は 8 要素以下だった）。

    - [wf]：先頭の深さが 0 で、隣どうしの深さが 1 ずつしか増えない（木の DFS 順になっている）
    - insert_child・unlink（子孫のない CTE だけ）・replace（Move）は [wf] を保つ
    - revoke のループ（最後の子孫を消すことを繰り返す）は、毎回「子孫のない CTE」を消し
      （delete_leaf の前提を満たし）、要素数の回数で止まり、結果は子孫の並びをちょうど取り除いた列で、
      [wf] を保ち、子孫は残らない *)

From Coq Require Import List Lia Arith.
Import ListNotations.

Definition node := (nat * nat)%type.   (* (CTE の物理アドレス, 深さ) *)
Definition dep (x : node) : nat := snd x.

Fixpoint steps (l : list node) : Prop :=
  match l with
  | a :: ((b :: _) as t) => dep b <= S (dep a) /\ steps t
  | _ => True
  end.

Definition head_ok (l : list node) : Prop :=
  match l with [] => True | a :: _ => dep a = 0 end.

Definition wf (l : list node) : Prop := head_ok l /\ steps l.

(** x の直後に子孫がない（has_children が false） *)
Definition no_children (x : node) (post : list node) : Prop :=
  match post with [] => True | y :: _ => dep y <= dep x end.

Lemma steps_app : forall l1 x l2,
  steps (l1 ++ x :: l2) <-> steps (l1 ++ [x]) /\ steps (x :: l2).
Proof.
  induction l1 as [|a l1 IH]; intros x l2; simpl.
  - destruct l2; simpl; tauto.
  - destruct l1 as [|b l1]; simpl.
    + destruct l2; simpl; tauto.
    + specialize (IH x l2). simpl in IH. tauto.
Qed.

Lemma steps_tail : forall a l, steps (a :: l) -> steps l.
Proof. intros a [|b l]; simpl; tauto. Qed.

(** 末尾の要素を深さの小さいもの（またはそれ以下）に替えても steps は保たれる *)
Lemma steps_last_le : forall l x y,
  steps (l ++ [x]) -> dep y <= dep x -> steps (l ++ [y]).
Proof.
  induction l as [|a l IH]; intros x y H Hle; simpl in *; auto.
  destruct l as [|b l]; simpl in *.
  - lia.
  - destruct H as [H1 H2]. split; auto. eapply IH; eauto.
Qed.

Lemma steps_prefix : forall l x, steps (l ++ [x]) -> steps l.
Proof.
  induction l as [|a l IH]; intros x H; simpl in *; auto.
  destruct l as [|b l]; simpl in *; auto.
  destruct H as [H1 H2]. split; auto. eapply IH; eauto.
Qed.

(** ** insert_child：parent（= x）の直後に深さ dep x + 1 の新しい CTE を入れる *)
Theorem insert_child_wf : forall pre x post n,
  wf (pre ++ x :: post) -> wf (pre ++ x :: (n, S (dep x)) :: post).
Proof.
  intros pre x post n [Hh Hs]. split.
  - destruct pre; simpl in *; auto.
  - apply steps_app in Hs as [H1 H2]. apply steps_app. split; auto.
    simpl. split; [unfold dep; simpl; lia|].
    destruct post as [|y post]; simpl in *; auto. destruct H2 as [H2a H2b]. unfold dep in *; simpl in *. split; [lia|]. destruct post; simpl in *; auto.
Qed.

(** ** unlink：子孫のない CTE を外す *)
Theorem unlink_wf : forall pre x post,
  wf (pre ++ x :: post) -> no_children x post -> wf (pre ++ post).
Proof.
  intros pre x post [Hh Hs] Hnc. apply steps_app in Hs as [H1 H2]. split.
  - destruct pre; simpl in *; auto.
    destruct post as [|y post]; simpl in *; auto. lia.
  - destruct post as [|y post].
    + rewrite app_nil_r. eapply steps_prefix; eauto.
    + apply steps_app. split.
      * eapply steps_last_le; eauto.
      * eapply steps_tail; eauto.
Qed.

(** ** replace（Move）：同じ位置・同じ深さに別の CTE を置く *)
Theorem replace_wf : forall pre x post n,
  wf (pre ++ x :: post) -> wf (pre ++ (n, dep x) :: post).
Proof.
  intros pre x post n [Hh Hs]. apply steps_app in Hs as [H1 H2]. split.
  - destruct pre; simpl in *; auto.
  - apply steps_app. split.
    + apply (steps_last_le _ x); [assumption|]. unfold dep; simpl; lia.
    + destruct post as [|y post]; simpl in *; auto.
Qed.

(** ** revoke *)

(** post の先頭から、深さが d より大きい要素（＝ d の CTE の子孫）の並びを切り出す *)
Fixpoint split_desc (d : nat) (post : list node) : list node * list node :=
  match post with
  | [] => ([], [])
  | y :: t => if d <? dep y then let (a, b) := split_desc d t in (y :: a, b) else ([], post)
  end.

Lemma split_desc_app : forall d post, fst (split_desc d post) ++ snd (split_desc d post) = post.
Proof.
  induction post as [|y t IH]; simpl; auto.
  destruct (d <? dep y); simpl; auto.
  destruct (split_desc d t) as [a b] eqn:E. simpl in *. now rewrite IH.
Qed.

Lemma split_desc_rest : forall d post, no_children (0, d) (snd (split_desc d post)).
Proof.
  induction post as [|y t IH]; simpl; auto.
  destruct (d <? dep y) eqn:E.
  - destruct (split_desc d t) as [a b]. simpl in *. auto.
  - simpl. unfold dep in *. apply Nat.ltb_ge in E. auto.
Qed.

Lemma split_desc_all_deeper : forall d post, Forall (fun y => d < dep y) (fst (split_desc d post)).
Proof.
  induction post as [|y t IH]; simpl; auto.
  destruct (d <? dep y) eqn:E; simpl; auto.
  destruct (split_desc d t) as [a b]. simpl in *. constructor; auto. now apply Nat.ltb_lt.
Qed.

(** 列 a のすべてが d より深く、b の先頭が d 以下なら、split_desc はちょうど (a, b) を返す *)
Lemma split_desc_exact : forall d a b,
  Forall (fun y => d < dep y) a -> no_children (0, d) b -> split_desc d (a ++ b) = (a, b).
Proof.
  induction a as [|y a IH]; intros b Ha Hb; simpl.
  - destruct b as [|z b]; simpl in *; auto.
    unfold dep in *. destruct (d <? snd z) eqn:E; auto. apply Nat.ltb_lt in E. simpl in Hb. lia.
  - inversion Ha; subst. apply Nat.ltb_lt in H1. rewrite H1. now rewrite IH.
Qed.

(** cdt.last_descendant：子孫のうちリスト上で最後のもの *)
Definition last_descendant (x : node) (post : list node) : option node :=
  match rev (fst (split_desc (dep x) post)) with [] => None | z :: _ => Some z end.

(** cnode.revoke のループ：最後の子孫があれば消す、を繰り返す（fuel は停止を示すための上限） *)
Fixpoint revoke_loop (fuel : nat) (x : node) (post : list node) : list node :=
  match fuel with
  | 0 => post
  | S f =>
      let (a, b) := split_desc (dep x) post in
      match rev a with
      | [] => post
      | z :: ra => revoke_loop f x (rev ra ++ b)
      end
  end.

(** 1 回分：最後の子孫 z を消すと、z は子孫を持たない（delete_leaf の前提）、
    結果は x の後ろの子孫の並びが 1 つ短くなったもの *)
Theorem revoke_step_leaf : forall x a z b,
  Forall (fun y => dep x < dep y) (a ++ [z]) -> no_children (0, dep x) b ->
  no_children z b /\ split_desc (dep x) (a ++ b) = (a, b).
Proof.
  intros x a z b Ha Hb. apply Forall_app in Ha as [Ha Hz]. inversion Hz; subst. split.
  - destruct b as [|y b]; simpl in *; auto. unfold dep in *; simpl in *; lia.
  - now apply split_desc_exact.
Qed.

Lemma revoke_loop_block : forall n x a b,
  length a <= n -> Forall (fun y => dep x < dep y) a -> no_children (0, dep x) b ->
  revoke_loop n x (a ++ b) = b.
Proof.
  induction n as [|n IH]; intros x a b Hlen Ha Hb.
  - destruct a; simpl in *; [auto|lia].
  - simpl. rewrite split_desc_exact by auto.
    destruct (rev a) as [|z ra] eqn:E.
    + apply (f_equal (@rev node)) in E. rewrite rev_involutive in E. subst. auto.
    + assert (Ea : a = rev ra ++ [z]).
      { apply (f_equal (@rev node)) in E. rewrite rev_involutive in E. rewrite E. reflexivity. }
      subst a. rewrite app_length in Hlen. simpl in Hlen.
      apply IH; auto; [lia|]. apply Forall_app in Ha. tauto.
Qed.

(** revoke の結果：x の子孫の並びがちょうど取り除かれ、それ以外はそのまま *)
Theorem revoke_result : forall x post,
  revoke_loop (length post) x post = snd (split_desc (dep x) post).
Proof.
  intros x post. pose proof (split_desc_app (dep x) post) as E.
  pose proof (split_desc_all_deeper (dep x) post) as Hd.
  pose proof (split_desc_rest (dep x) post) as Hr.
  destruct (split_desc (dep x) post) as [a b]. simpl in *. subst post.
  apply revoke_loop_block; auto. rewrite app_length. lia.
Qed.

(** revoke_complete：revoke の後、x に子孫は残らない（上限なし） *)
Theorem revoke_complete : forall x post,
  no_children x (revoke_loop (length post) x post).
Proof.
  intros x post. rewrite revoke_result. pose proof (split_desc_rest (dep x) post).
  destruct (snd (split_desc (dep x) post)); simpl in *; auto.
Qed.

(** revoke の後も列は wf *)
Theorem revoke_wf : forall pre x post,
  wf (pre ++ x :: post) -> wf (pre ++ x :: revoke_loop (length post) x post).
Proof.
  intros pre x post Hwf. rewrite revoke_result.
  rewrite <- (split_desc_app (dep x) post) in Hwf.
  pose proof (split_desc_all_deeper (dep x) post) as Hd.
  pose proof (split_desc_rest (dep x) post) as Hr.
  destruct (split_desc (dep x) post) as [a b]. simpl in *.
  (* a を後ろから 1 つずつ外す：各回 unlink_wf を使う *)
  revert b Hwf Hr. induction a as [|y a IH] using rev_ind; intros b Hwf Hr; simpl in *; auto.
  apply Forall_app in Hd as [Hd Hy]. inversion Hy; subst.
  apply IH; auto.
  replace (pre ++ x :: (a ++ [y]) ++ b) with ((pre ++ x :: a) ++ y :: b) in Hwf
    by (rewrite <- !app_assoc; reflexivity).
  apply unlink_wf in Hwf.
  - now rewrite <- app_assoc in Hwf.
  - (* y は x より深く、b の先頭は x 以下の深さなので、y は子孫を持たない *)
    destruct b as [|z b]; simpl in *; auto. unfold dep in *; simpl in *; lia.
Qed.
