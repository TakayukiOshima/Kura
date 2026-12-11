(** * cap_mint_rights・cap_mint_badge を派生の連鎖に広げる（kernel/src/object/types.tsr の Cap.derive）

    Z3 の cap_mint_rights は 1 回の derive について「子の権限 ⊆ 親の権限」を確かめた。
    ここでは何回 derive を重ねても（Copy・Mint の連鎖の長さに上限を置かずに）、
    子孫の権限は根の権限の部分集合で、一度付いた badge は変わらないことを証明する。

    Cap.derive：rights' = (rights & 31) & rights_mask（Cap.new が 5 ビットに切る）、
                badge' = badgeable かつ w1 = 0 かつ Some(b) なら b、そうでなければ w1 *)

From Coq Require Import NArith List Bool.
Import ListNotations.
Open Scope N_scope.

Definition derive_rights (r mask : N) : N := N.land (N.land r 31) mask.

Definition subset (a b : N) : Prop := N.land a b = a.

Lemma subset_trans : forall a b c, subset a b -> subset b c -> subset a c.
Proof.
  unfold subset. intros a b c Hab Hbc. rewrite <- Hab, <- N.land_assoc, Hbc. reflexivity.
Qed.

Lemma subset_refl : forall a, subset a a.
Proof. intro. apply N.land_diag. Qed.

Lemma derive_subset : forall r m, subset (derive_rights r m) (N.land r 31).
Proof.
  unfold subset, derive_rights. intros.
  rewrite (N.land_comm (N.land (N.land r 31) m)), N.land_assoc, N.land_diag. reflexivity.
Qed.

Lemma land31_subset : forall r, subset (N.land r 31) r.
Proof.
  unfold subset. intros. rewrite (N.land_comm (N.land r 31)), N.land_assoc, N.land_diag. reflexivity.
Qed.

(** 派生の連鎖：masks の順に derive を重ねる *)
Definition derive_chain (r : N) (masks : list N) : N := fold_left derive_rights masks r.

Theorem chain_rights_subset : forall masks r, subset (derive_chain r masks) r.
Proof.
  induction masks as [|m ms IH]; intros r; simpl.
  - apply subset_refl.
  - eapply subset_trans; [apply IH|].
    eapply subset_trans; [apply derive_subset|apply land31_subset].
Qed.

(** badge *)
Definition derive_badge (badgeable : bool) (w1 : N) (b : option N) : N :=
  if badgeable && (w1 =? 0) then match b with Some x => x | None => w1 end else w1.

Definition badge_chain (badgeable : bool) (w1 : N) (bs : list (option N)) : N :=
  fold_left (derive_badge badgeable) bs w1.

Theorem chain_badge_fixed : forall bs badgeable w1, w1 <> 0 -> badge_chain badgeable w1 bs = w1.
Proof.
  induction bs as [|b bs IH]; intros badgeable w1 H; simpl; auto.
  unfold derive_badge. apply N.eqb_neq in H as H'. rewrite H', Bool.andb_false_r. apply IH.
  apply N.eqb_neq. auto.
Qed.

(** badge が付いた後は、その後の連鎖で変わらない（最初に付いた badge が残る） *)
Theorem chain_badge_first : forall pre post badgeable w1,
  badge_chain badgeable w1 pre <> 0 ->
  badge_chain badgeable w1 (pre ++ post) = badge_chain badgeable w1 pre.
Proof.
  intros. unfold badge_chain at 1. rewrite fold_left_app. apply chain_badge_fixed. auto.
Qed.
