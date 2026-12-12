(** * コンパイラの出力についての証明（LR-12）：Cap.derive

    gen/KuraVir.v は tools/vir.py が Tsurugi コンパイラの出力（LLVM IR）から自動で訳した関数で、手で写したモデルではない。
    ここでは、その cap_derive（kernel/src/object/types.tsr の Cap.derive を、呼び出す Cap.new・typ・rights・size_bits・obj
    ごと訳したもの）について次を証明する：
      - 64 ビットの値と、正しい Option の判別子（0 か 1）なら panic せずに結果を返す
      - 子の権限は Rights.v のモデル derive_rights（親の権限 & mask）、種別・size_bits・オブジェクトは親と同じ
      - 子の w1（badge）は Rights.v のモデル derive_badge（Endpoint・Notification で、まだ badge がないときだけ付く）
      - 子も 64 ビットに収まる（次の derive の前提を満たす）
    これにより Rights.v の連鎖の定理（chain_rights_subset・chain_badge_fixed）が、モデルではなく生成されたコードに対して成り立つ
    （impl_chain_rights_subset・impl_chain_badge_fixed）。 *)

From Coq Require Import NArith Bool List Lia Btauto.
From Kura Require Import Rights KuraVir.
Import ListNotations.
Open Scope N_scope.

(** ---------------- ビットの補題 ---------------- *)

Lemma ones_bit : forall n m, N.testbit (N.ones n) m = (m <? n).
Proof.
  intros n m. destruct (N.ltb_spec m n).
  - apply N.ones_spec_low. auto.
  - apply N.ones_spec_high. auto.
Qed.

Lemma shiftl_bit : forall a n m, N.testbit (N.shiftl a n) m = if m <? n then false else N.testbit a (m - n).
Proof.
  intros a n m. destruct (N.ltb_spec m n).
  - apply N.shiftl_spec_low. auto.
  - apply N.shiftl_spec_high'. auto.
Qed.

Lemma small_bit : forall a k i, a < 2 ^ k -> k <= i -> N.testbit a i = false.
Proof.
  intros a k i Ha Hi. rewrite <- (N.mod_small a (2 ^ k)) by auto. apply N.mod_pow2_bits_high. auto.
Qed.

Lemma bits_lt : forall a k, (forall i, k <= i -> N.testbit a i = false) -> a < 2 ^ k.
Proof.
  intros a k H.
  assert (Hz : N.shiftr a k = 0).
  { apply N.bits_inj. intro i. rewrite N.shiftr_spec', N.bits_0. apply H. lia. }
  apply N.shiftr_eq_0_iff in Hz as [-> | [Hp Hl]].
  - assert (2 ^ k <> 0) by (apply N.pow_nonzero; lia). lia.
  - apply N.log2_lt_pow2; auto.
Qed.

Lemma c31 : 31 = N.ones 5. Proof. reflexivity. Qed.
Lemma c63 : 63 = N.ones 6. Proof. reflexivity. Qed.
Lemma c48 : 281474976710655 = N.ones 48. Proof. reflexivity. Qed.

(** 比較 a <? b のうち、仮定から lia で決まるものを true・false に置き換える *)
Ltac decide_ltb :=
  repeat match goal with
  | |- context [?a <? ?b] =>
      first [ rewrite (proj2 (N.ltb_lt a b)) by lia | rewrite (proj2 (N.ltb_ge a b)) by lia ]
  end.

(** ビットの番号 i を k の前後に分けて、比較を決める *)
Ltac bitcase i k := destruct (N.lt_ge_cases i k); decide_ltb.

(** Cap.new の w0 の欄 *)
Definition new0 (t r s o : N) : N :=
  N.lor (N.lor (N.lor (shl64 t 59) (shl64 (N.land r 31) 54)) (shl64 (N.land s 63) 48)) (N.land o 281474976710655).

Lemma cap_new_eq : forall t r s o w1, cap_new t r s o w1 = Some (new0 t r s o, w1).
Proof. reflexivity. Qed.

Ltac expand := unfold new0, shl64; rewrite ?c31, ?c63, ?c48;
  repeat (rewrite ?N.lor_spec, ?N.land_spec, ?N.shiftr_spec', ?shiftl_bit, ?ones_bit).

Ltac fin := repeat rewrite ?andb_false_r, ?orb_false_r, ?andb_true_r, ?orb_false_l, ?andb_false_l, ?andb_true_l;
  try reflexivity; try (f_equal; lia).

Lemma new0_typ : forall t r s o, t < 32 -> N.shiftr (new0 t r s o) 59 = t.
Proof.
  intros t r s o Ht. apply N.bits_inj. intro i. expand. bitcase i 5; fin.
  all: try (symmetry; apply small_bit with 5; [assumption|lia]).
Qed.

Lemma new0_rights : forall t r s o, N.land (N.shiftr (new0 t r s o) 54) 31 = N.land r 31.
Proof.
  intros t r s o. apply N.bits_inj. intro i. rewrite c31. expand. bitcase i 5; fin.
Qed.

Lemma new0_size : forall t r s o, N.land (N.shiftr (new0 t r s o) 48) 63 = N.land s 63.
Proof.
  intros t r s o. apply N.bits_inj. intro i. rewrite c63. expand. bitcase i 6; fin.
Qed.

Lemma new0_obj : forall t r s o, N.land (new0 t r s o) 281474976710655 = N.land o 281474976710655.
Proof.
  intros t r s o. apply N.bits_inj. intro i. rewrite c48. expand. bitcase i 48; fin.
Qed.

Lemma new0_lt : forall t r s o, new0 t r s o < 2 ^ 64.
Proof.
  intros. apply bits_lt. intros i Hi. expand. decide_ltb; fin.
Qed.

Lemma typ_lt : forall w0, w0 < 2 ^ 64 -> N.shiftr w0 59 < 32.
Proof.
  intros w0 H. rewrite N.shiftr_div_pow2. apply N.Div0.div_lt_upper_bound.
  change 32 with (2 ^ 5). rewrite <- N.pow_add_r. exact H.
Qed.

(** ---------------- Cap.derive ---------------- *)

(** 訳した関数が読む欄（gen/KuraVir.v の cap_typ・cap_rights・cap_size_bits・cap_obj と同じ式） *)
Definition typ (w0 : N) : N := N.shiftr w0 59.
Definition rights (w0 : N) : N := N.land (N.shiftr w0 54) 31.
Definition size_bits (w0 : N) : N := N.land (N.shiftr w0 48) 63.
Definition obj (w0 : N) : N := N.land w0 281474976710655.

(** OBJ_ENDPOINT = 5、OBJ_NOTIFICATION = 6（abi/src/lib.tsr。コンパイラの出力の定数をそのまま使っている） *)
Definition badgeable (w0 : N) : bool := (typ w0 =? 5) || (typ w0 =? 6).

Definition opt (tag v : N) : option N := if tag =? 1 then Some v else None.

Definition child (w0 w1 mask tag v : N) : N * N :=
  (new0 (typ w0) (N.land (rights w0) mask) (size_bits w0) (obj w0),
   derive_badge (badgeable w0) w1 (opt tag v)).

Theorem cap_derive_spec : forall w0 w1 mask tag v,
  tag <= 1 -> cap_derive w0 w1 mask tag v = Some (child w0 w1 mask tag v).
Proof.
  intros w0 w1 mask tag v Ht. unfold cap_derive, child, derive_badge, badgeable, opt, typ, rights, size_bits, obj.
  cbn [cap_typ cap_rights cap_size_bits cap_obj]. rewrite !cap_new_eq.
  assert (tag = 0 \/ tag = 1) as [-> | ->] by lia;
  destruct (N.shiftr w0 59 =? 5) eqn:E5; destruct (N.shiftr w0 59 =? 6) eqn:E6; destruct (w1 =? 0) eqn:Ew.
  (* simpl は N の算術を展開して遅くなるので、真偽値の演算だけを計算する *)
  all: cbv beta iota zeta delta [orb andb N.eqb Pos.eqb negb]; reflexivity.
Qed.

Theorem cap_derive_fields : forall w0 w1 mask tag v,
  w0 < 2 ^ 64 -> tag <= 1 ->
  exists c0 c1, cap_derive w0 w1 mask tag v = Some (c0, c1) /\
    typ c0 = typ w0 /\
    rights c0 = derive_rights (rights w0) mask /\
    size_bits c0 = size_bits w0 /\
    obj c0 = obj w0 /\
    c1 = derive_badge (badgeable w0) w1 (opt tag v) /\
    c0 < 2 ^ 64.
Proof.
  intros w0 w1 mask tag v Hw Ht. rewrite cap_derive_spec by auto. unfold child.
  eexists; eexists; split; [reflexivity|]. unfold typ, rights, size_bits, obj, derive_rights.
  repeat split.
  - apply new0_typ. apply typ_lt. auto.
  - rewrite new0_rights. apply N.bits_inj. intro i. rewrite !N.land_spec. btauto.
  - rewrite new0_size. apply N.bits_inj. intro i. rewrite !N.land_spec. btauto.
  - rewrite new0_obj. apply N.bits_inj. intro i. rewrite !N.land_spec. btauto.
  - apply new0_lt.
Qed.

(** ---------------- 派生の連鎖：生成されたコードを何回重ねても ---------------- *)

(** 生成された cap_derive を (mask, tag, v) の列の順に適用する（途中で None なら None） *)
Fixpoint impl_chain (c : N * N) (steps : list (N * N * N)) : option (N * N) :=
  match steps with
  | [] => Some c
  | (m, t, v) :: rest =>
      match cap_derive (fst c) (snd c) m t v with
      | Some c' => impl_chain c' rest
      | None => None
      end
  end.

Definition tags_ok (steps : list (N * N * N)) : Prop := Forall (fun s => snd (fst s) <= 1) steps.

Lemma impl_chain_some : forall steps w0 w1, w0 < 2 ^ 64 -> tags_ok steps ->
  exists c, impl_chain (w0, w1) steps = Some c /\ fst c < 2 ^ 64.
Proof.
  induction steps as [|[[m t] v] rest IH]; intros w0 w1 Hw Hok; cbn [impl_chain].
  - eauto.
  - inversion Hok; subst. cbn [fst snd] in *.
    destruct (cap_derive_fields w0 w1 m t v Hw H1) as [c0 [c1 [-> [_ [_ [_ [_ [_ Hlt]]]]]]]].
    apply IH; auto.
Qed.

(** 権限：子孫の権限は根の権限の部分集合（Rights.v の subset）。種別とオブジェクトは変わらない *)
Theorem impl_chain_rights_subset : forall steps w0 w1 c,
  w0 < 2 ^ 64 -> tags_ok steps -> impl_chain (w0, w1) steps = Some c ->
  subset (rights (fst c)) (rights w0) /\ typ (fst c) = typ w0 /\ obj (fst c) = obj w0.
Proof.
  induction steps as [|[[m t] v] rest IH]; intros w0 w1 c Hw Hok Hc; cbn [impl_chain fst snd] in Hc.
  - inversion Hc; subst. cbn [fst]. split; [apply subset_refl|auto].
  - inversion Hok; subst. cbn [fst snd] in *.
    destruct (cap_derive_fields w0 w1 m t v Hw H1) as [c0 [c1 [Hd [Ht [Hr [_ [Ho [_ Hlt]]]]]]]].
    rewrite Hd in Hc. destruct (IH c0 c1 c Hlt H2 Hc) as [Hs [Ht' Ho']]. repeat split.
    + eapply subset_trans; [exact Hs|]. rewrite Hr. unfold rights.
      eapply subset_trans; [apply derive_subset|]. unfold subset.
      apply N.bits_inj. intro i. rewrite !N.land_spec. btauto.
    + congruence.
    + congruence.
Qed.

(** badge：一度付いた badge は、生成されたコードで何回 derive しても変わらない *)
Theorem impl_chain_badge_fixed : forall steps w0 w1 c,
  w0 < 2 ^ 64 -> tags_ok steps -> w1 <> 0 -> impl_chain (w0, w1) steps = Some c -> snd c = w1.
Proof.
  induction steps as [|[[m t] v] rest IH]; intros w0 w1 c Hw Hok Hn Hc; cbn [impl_chain fst snd] in Hc.
  - inversion Hc; auto.
  - inversion Hok; subst. cbn [fst snd] in *.
    destruct (cap_derive_fields w0 w1 m t v Hw H1) as [c0 [c1 [Hd [_ [_ [_ [_ [Hb Hlt]]]]]]]].
    rewrite Hd in Hc.
    assert (E : c1 = w1). { rewrite Hb. unfold derive_badge. apply N.eqb_neq in Hn. rewrite Hn, andb_false_r. reflexivity. }
    rewrite E in Hc. eapply IH; eauto.
Qed.

(** badge を付けられるのは Endpoint・Notification で、まだ badge のないケイパビリティだけ *)
Theorem impl_badge_only_when_allowed : forall w0 w1 mask tag v c0 c1,
  cap_derive w0 w1 mask tag v = Some (c0, c1) -> c1 <> w1 ->
  badgeable w0 = true /\ w1 = 0 /\ tag = 1.
Proof.
  intros w0 w1 mask tag v c0 c1 Hd Hne.
  assert (tag <= 1 \/ 1 < tag) as [Ht|Ht] by lia.
  - rewrite cap_derive_spec in Hd by auto. unfold child in Hd.
    (* injection は new0 を計算しようとして遅いので、2 つ目の欄だけを取り出す *)
    apply (f_equal (fun o => match o with Some p => snd p | None => 0 end)) in Hd.
    cbv beta iota delta [snd] in Hd. subst c1. unfold derive_badge, opt in *.
    destruct (badgeable w0), (w1 =? 0) eqn:E, (tag =? 1) eqn:T; cbv beta iota delta [andb] in *; try congruence.
    apply N.eqb_eq in E. apply N.eqb_eq in T. auto.
  - (* 判別子が 0・1 でなければ unreachable（None）なので、結果は返らない *)
    assert (T1 : (tag =? 1) = false) by (apply N.eqb_neq; lia).
    assert (T0 : (tag =? 0) = false) by (apply N.eqb_neq; lia).
    unfold cap_derive in Hd. cbn [cap_typ] in Hd. rewrite ?T1, ?T0 in Hd.
    destruct (N.shiftr w0 59 =? 5); destruct (N.shiftr w0 59 =? 6);
    cbv beta iota zeta delta [orb andb negb] in Hd; rewrite ?T1, ?T0 in Hd; discriminate.
Qed.
