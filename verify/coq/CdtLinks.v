(** * CDT のリンク（prev・next・深さ）の書換えが列の操作を正しく実現すること

    kernel/src/object/cdt.tsr の insert_child・unlink・replace は、CTE の prev・next・深さの欄を
    書き換える。ここでは CTE の欄を「物理アドレス → (prev, next, 深さ)」の関数 [h] で表し、
    [repr h l]（h のリンクが列 l をちょうど表している：各要素の prev は前の要素、next は次の要素、
    先頭の prev と末尾の next は 0、深さは列の深さ、同じ CTE は 2 度現れない）が、各操作の書換えの後に
    CdtList の対応する列の操作の結果について成り立つことを、列の長さに上限を置かずに証明する。
    CdtList の性質（DFS 順・revoke の完全性）と合わせて、リンクの上でも同じ性質が成り立つ。 *)

From Coq Require Import List Lia Arith Permutation.
Import ListNotations.
From Kura Require Import CdtList.

Definition cell := (nat * nat * nat)%type.          (* (prev, next, depth) *)
Definition heap := nat -> cell.
Definition prv (h : heap) i := fst (fst (h i)).
Definition nxt (h : heap) i := snd (fst (h i)).
Definition dp  (h : heap) i := snd (h i).

Definition upd (h : heap) (i : nat) (v : cell) : heap :=
  fun j => if Nat.eq_dec j i then v else h j.

(** cdt.tsr の set・set_prev・set_next（set_prev・set_next は深さの欄を変えない） *)
Definition set_all (h : heap) i p n d := upd h i (p, n, d).
Definition set_prev (h : heap) i p := upd h i (p, nxt h i, dp h i).
Definition set_next (h : heap) i n := upd h i (prv h i, n, dp h i).

Definition head_id (l : list node) : nat := match l with [] => 0 | (j, _) :: _ => j end.

Fixpoint chain (h : heap) (p : nat) (l : list node) : Prop :=
  match l with
  | [] => True
  | (i, d) :: t => i <> 0 /\ prv h i = p /\ nxt h i = head_id t /\ dp h i = d /\ chain h i t
  end.

Definition ids (l : list node) := map fst l.
Definition repr (h : heap) (l : list node) := chain h 0 l /\ NoDup (ids l).

(** 列の前の部分の chain（末尾の next は e） *)
Fixpoint chainx (h : heap) (p : nat) (l : list node) (e : nat) : Prop :=
  match l with
  | [] => True
  | (i, d) :: t => i <> 0 /\ prv h i = p /\ nxt h i = (match t with [] => e | _ => head_id t end)
                   /\ dp h i = d /\ chainx h i t e
  end.

Fixpoint last_id (p : nat) (l : list node) : nat :=
  match l with [] => p | (i, _) :: t => last_id i t end.

Lemma chain_split : forall l1 l2 h p,
  chain h p (l1 ++ l2) <-> chainx h p l1 (head_id l2) /\ chain h (last_id p l1) l2.
Proof.
  induction l1 as [|[i d] t IH]; intros l2 h p; simpl; [tauto|].
  rewrite IH. destruct t as [|[j e] t']; simpl; tauto.
Qed.

Lemma chainx_frame : forall l h h' p e,
  (forall i, In i (ids l) -> h' i = h i) -> chainx h p l e -> chainx h' p l e.
Proof.
  induction l as [|[i d] t IH]; intros h h' p e Heq H; simpl in *; auto.
  unfold prv, nxt, dp in *. rewrite Heq by auto.
  destruct H as (H1 & H2 & H3 & H4 & H5). repeat split; auto.
  eapply IH; eauto.
Qed.

Lemma chain_frame : forall l h h' p,
  (forall i, In i (ids l) -> h' i = h i) -> chain h p l -> chain h' p l.
Proof.
  induction l as [|[i d] t IH]; intros h h' p Heq H; simpl in *; auto.
  unfold prv, nxt, dp in *. rewrite Heq by auto.
  destruct H as (H1 & H2 & H3 & H4 & H5). repeat split; auto.
  eapply IH; eauto.
Qed.

(** 前の部分の最後の要素の next だけを書き換える *)
Lemma chainx_last : forall l y dy h h' p e e',
  chainx h p (l ++ [(y, dy)]) e -> (forall i, In i (ids l) -> h' i = h i) ->
  prv h' y = prv h y -> dp h' y = dp h y -> nxt h' y = e' -> chainx h' p (l ++ [(y, dy)]) e'.
Proof.
  induction l as [|[i d] t IH]; intros y dy h h' p e e' H Heq Hp Hd Hn; simpl in *.
  - destruct H as (H1 & H2 & H3 & H4 & H5). repeat split; congruence.
  - destruct H as (H1 & H2 & H3 & H4 & H5).
    unfold prv, nxt, dp in *. rewrite Heq by auto. repeat split; auto.
    + destruct t as [|[j f] t]; simpl in *; auto.
    + eapply IH; eauto.
Qed.

Lemma chainx_nonzero : forall l h p e, chainx h p l e -> l <> [] -> last_id p l <> 0.
Proof.
  induction l as [|[i d] t IH]; intros h p e H Hne; simpl in *; [congruence|].
  destruct t as [|x t]; simpl in *; [tauto|]. eapply IH; [apply H|congruence].
Qed.

Lemma last_id_app : forall l y dy p, last_id p (l ++ [(y, dy)]) = y.
Proof. induction l as [|[i d] t IH]; intros; simpl; auto. Qed.

Lemma NoDup_insert : forall (l1 l2 : list nat) n,
  NoDup (l1 ++ l2) -> ~ In n (l1 ++ l2) -> NoDup (l1 ++ n :: l2).
Proof.
  intros. eapply Permutation_NoDup; [apply Permutation_middle|]. now constructor.
Qed.

Lemma nodup_disj : forall (l1 l2 : list nat) x, NoDup (l1 ++ l2) -> In x l1 -> In x l2 -> False.
Proof.
  induction l1 as [|a l1 IH]; intros l2 x H H1 H2; simpl in *; auto.
  inversion H as [|y l Hy Hl]; subst. destruct H1 as [->|H1].
  - apply Hy. apply in_app_iff. auto.
  - eapply IH; eauto.
Qed.

Lemma chainx_ids_nonzero : forall l h p e j, chainx h p l e -> In j (ids l) -> j <> 0.
Proof.
  induction l as [|[i d] t IH]; intros h p e j H Hj; simpl in *; [tauto|].
  destruct Hj as [->|Hj]; [tauto|]. eapply IH; [apply H|auto].
Qed.

Lemma upd_eq : forall h i v j, upd h i v j = if Nat.eq_dec j i then v else h j.
Proof. reflexivity. Qed.

Ltac cells := unfold set_prev, set_next, set_all, prv, nxt, dp in *; rewrite ?upd_eq;
  repeat (match goal with |- context [Nat.eq_dec ?a ?b] => destruct (Nat.eq_dec a b); subst end);
  simpl; try congruence; try tauto.

(** ** insert_child（parent の直後に new を、深さ parent + 1 で入れる） *)
Definition insert_child (h : heap) (parent new : nat) : heap :=
  let d := S (dp h parent) in
  let after := nxt h parent in
  let h1 := set_all h new parent after d in
  let h2 := set_next h1 parent new in
  if Nat.eq_dec after 0 then h2 else set_prev h2 after new.

Theorem insert_child_repr : forall pre p d post h n,
  repr h (pre ++ (p, d) :: post) -> n <> 0 -> ~ In n (ids (pre ++ (p, d) :: post)) ->
  repr (insert_child h p n) (pre ++ (p, d) :: (n, S d) :: post).
Proof.
  intros pre p d post h n [Hc Hnd] Hn0 Hnin.
  unfold ids in *. rewrite map_app in *. simpl in *.
  pose proof (NoDup_remove_2 _ _ _ Hnd) as Hpnin.
  pose proof (NoDup_remove_1 _ _ _ Hnd) as Hnd1.
  rewrite in_app_iff in Hpnin, Hnin. simpl in Hnin.
  split.
  2:{ unfold ids. rewrite map_app. simpl.
      replace (map fst pre ++ p :: n :: map fst post) with ((map fst pre ++ [p]) ++ n :: map fst post)
        by (rewrite <- app_assoc; reflexivity).
      apply NoDup_insert.
      - rewrite <- app_assoc. exact Hnd.
      - rewrite <- app_assoc. simpl. rewrite in_app_iff. simpl. tauto. }
  apply chain_split in Hc as [Hpre Hc]. apply chain_split. simpl in Hc |- *.
  destruct Hc as (Hp0 & Hpq & Hpn & Hpd & Hct).
  set (a := head_id post) in *.
  assert (Hanp : a <> p) by (unfold a; destruct post as [|[a' ad] post]; simpl in *; [congruence|];
                              intro; subst; apply Hpnin; auto).
  assert (Hann : a <> n) by (unfold a; destruct post as [|[a' ad] post]; simpl in *; [congruence|];
                              intro; subst; tauto).
  (* 書換え後の各 CTE の欄 *)
  set (h' := insert_child h p n).
  assert (Cp : h' p = (prv h p, n, dp h p)).
  { unfold h', insert_child. rewrite Hpn. destruct (Nat.eq_dec a 0); cells. }
  assert (Cn : h' n = (p, a, S d)).
  { unfold h', insert_child. rewrite Hpn, Hpd. destruct (Nat.eq_dec a 0); cells. }
  assert (Ca : a <> 0 -> h' a = (n, nxt h a, dp h a)).
  { intro Ha. unfold h', insert_child. rewrite Hpn. destruct (Nat.eq_dec a 0); cells. }
  assert (Co : forall j, j <> p -> j <> n -> j <> a -> h' j = h j).
  { intros j Hjp Hjn Hja. unfold h', insert_child. rewrite Hpn. destruct (Nat.eq_dec a 0); cells. }
  split.
  - eapply chainx_frame; [|exact Hpre]. intros j Hj. apply Co.
    + intro; subst; tauto.
    + intro; subst. tauto.
    + intro; subst. unfold a in Hj. destruct post as [|[a' ad] post]; simpl in *.
      * eapply chainx_ids_nonzero; eauto.
      * eapply nodup_disj; [exact Hnd|exact Hj|]. right. left. auto.
  - assert (Pp : prv h' p = prv h p) by (unfold prv; rewrite Cp; reflexivity).
    assert (Np : nxt h' p = n) by (unfold nxt; rewrite Cp; reflexivity).
    assert (Dp : dp h' p = dp h p) by (unfold dp; rewrite Cp; reflexivity).
    assert (Pn : prv h' n = p) by (unfold prv; rewrite Cn; reflexivity).
    assert (Nn : nxt h' n = a) by (unfold nxt; rewrite Cn; reflexivity).
    assert (Dn : dp h' n = S d) by (unfold dp; rewrite Cn; reflexivity).
    simpl. rewrite Pp, Np, Dp, Pn, Nn, Dn. repeat split; auto.
    destruct post as [|[a' ad] post]; simpl in *; auto.
    destruct Hct as (Ha0 & Hap & Han & Had & Hrest). subst a.
    assert (Pa : prv h' a' = n) by (unfold prv; rewrite Ca; auto).
    assert (Na : nxt h' a' = nxt h a') by (unfold nxt; rewrite Ca; auto).
    assert (Da : dp h' a' = dp h a') by (unfold dp; rewrite Ca; auto).
    rewrite Pa, Na, Da. repeat split; auto.
    eapply chain_frame; [|exact Hrest]. intros j Hj. apply Co.
    + intro E; rewrite E in Hj. apply Hpnin. right. simpl. auto.
    + intro E; rewrite E in Hj. tauto.
    + intro E; rewrite E in Hj. apply NoDup_app_remove_l in Hnd1. inversion Hnd1. auto.
Qed.

(** 前の部分 pre の最後の要素の next を書き換え、それ以外の pre の CTE は変えない場合の chainx *)
Lemma pre_relink : forall pre h h' e e',
  chainx h 0 pre e -> NoDup (ids pre) ->
  (forall j, In j (ids pre) -> j <> last_id 0 pre -> h' j = h j) ->
  (pre <> [] -> prv h' (last_id 0 pre) = prv h (last_id 0 pre) /\ dp h' (last_id 0 pre) = dp h (last_id 0 pre)
                /\ nxt h' (last_id 0 pre) = e') ->
  chainx h' 0 pre e'.
Proof.
  intros pre h h' e e' H Hnd Heq Hl.
  destruct pre as [|z pre0] using rev_ind; [simpl; auto|]. clear IHpre0.
  destruct z as [y dy]. rewrite last_id_app in *.
  destruct Hl as (H1 & H2 & H3); [destruct pre0; simpl; congruence|].
  eapply chainx_last; eauto. intros j Hj. apply Heq.
  - unfold ids. rewrite map_app. apply in_app_iff. auto.
  - intro E. subst. unfold ids in Hnd. rewrite map_app in Hnd. simpl in Hnd.
    apply NoDup_remove_2 in Hnd. rewrite app_nil_r in Hnd. auto.
Qed.

Lemma chain_ids_nonzero : forall l h p j, chain h p l -> In j (ids l) -> j <> 0.
Proof.
  induction l as [|[i d] t IH]; intros h p j H Hj; simpl in *; [tauto|].
  destruct Hj as [->|Hj]; [tauto|]. eapply IH; [apply H|auto].
Qed.

Lemma last_id_in : forall pre, pre <> [] -> In (last_id 0 pre) (ids pre).
Proof.
  intros pre Hne. destruct pre as [|z pre0] using rev_ind; [congruence|]. destruct z as [y dy].
  rewrite last_id_app. unfold ids. rewrite map_app. apply in_app_iff. simpl. auto.
Qed.

Lemma last_id_nil : forall pre, pre = [] -> last_id 0 pre = 0.
Proof. intros; subst; reflexivity. Qed.

(** ** unlink（pa をリストから外す） *)
Definition unlink (h : heap) (x : nat) : heap :=
  let p := prv h x in
  let n := nxt h x in
  let h1 := if Nat.eq_dec p 0 then h else set_next h p n in
  let h2 := if Nat.eq_dec n 0 then h1 else set_prev h1 n p in
  set_all h2 x 0 0 0.

Theorem unlink_repr : forall pre x dx post h,
  repr h (pre ++ (x, dx) :: post) ->
  repr (unlink h x) (pre ++ post) /\ unlink h x x = (0, 0, 0).
Proof.
  intros pre x dx post h [Hc Hnd].
  unfold ids in Hnd. rewrite map_app in Hnd. simpl in Hnd.
  pose proof (NoDup_remove_2 _ _ _ Hnd) as Hxnin. pose proof (NoDup_remove_1 _ _ _ Hnd) as Hnd1.
  rewrite in_app_iff in Hxnin.
  apply chain_split in Hc as [Hpre Hc]. simpl in Hc.
  destruct Hc as (Hx0 & Hxp & Hxn & Hxd & Hct).
  set (p := last_id 0 pre) in *. set (n := head_id post) in *.
  assert (Pin : p <> 0 -> In p (ids pre)).
  { intro H0. destruct pre as [|z pre']; [exfalso; apply H0; reflexivity|]. apply last_id_in. congruence. }
  assert (Nin : n <> 0 -> In n (ids post)).
  { unfold n. destruct post as [|[a ad] post]; simpl; [congruence|auto]. }
  assert (Hpx : p <> x) by (intro E; destruct (Nat.eq_dec p 0); [congruence|]; apply Hxnin; left; rewrite <- E; auto).
  assert (Hnx : n <> x) by (intro E; destruct (Nat.eq_dec n 0); [congruence|]; apply Hxnin; right; rewrite <- E; auto).
  assert (Hpn : p <> 0 -> p <> n).
  { intros Hp0 E. apply (nodup_disj (ids pre) (ids post) p); auto. rewrite E. apply Nin. congruence. }
  set (h' := unlink h x).
  assert (Cx : h' x = (0, 0, 0)) by (unfold h', unlink; cells).
  assert (Cp : p <> 0 -> h' p = (prv h p, n, dp h p)).
  { intro. unfold h', unlink. rewrite Hxp, Hxn. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  assert (Cn : n <> 0 -> h' n = (p, nxt h n, dp h n)).
  { intro. unfold h', unlink. rewrite Hxp, Hxn. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  assert (Co : forall j, j <> p -> j <> n -> j <> x -> h' j = h j).
  { intros. unfold h', unlink. rewrite Hxp, Hxn. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  split; [|exact Cx]. split.
  2:{ unfold ids. rewrite map_app. auto. }
  apply chain_split. split.
  - eapply pre_relink; eauto.
    + eapply NoDup_app_remove_r. eauto.
    + intros j Hj Hjp. apply Co; auto.
      * intro E. rewrite E in Hj. apply (nodup_disj (ids pre) (ids post) n); auto.
        apply Nin. eapply chainx_ids_nonzero; eauto.
      * intro E. rewrite E in Hj. auto.
    + intro Hne. fold p. assert (p <> 0) by (eapply chainx_nonzero; eauto).
      unfold prv, nxt, dp. rewrite Cp by auto. simpl. auto.
  - fold p. destruct post as [|[a ad] post]; simpl in *; auto.
    destruct Hct as (Ha0 & Hap & Han & Had & Hrest).
    assert (Ena : n = a) by reflexivity.
    pose proof (Cn ltac:(rewrite Ena; exact Ha0)) as Ca. rewrite Ena in Ca.
    unfold prv, nxt, dp in *. rewrite Ca. simpl. repeat split; auto.
    eapply chain_frame; [|exact Hrest]. intros j Hj. apply Co.
    + intro E. rewrite E in Hj. destruct (Nat.eq_dec p 0) as [P0|P0].
      * rewrite P0 in Hj. eapply chain_ids_nonzero; eauto.
      * apply (nodup_disj (ids pre) (ids ((a, ad) :: post)) p); auto. simpl. auto.
    + intro E. rewrite E in Hj. apply NoDup_app_remove_l in Hnd1. inversion Hnd1. auto.
    + intro E. rewrite E in Hj. auto.
Qed.

(** ** replace（old の位置・深さを new が引き継ぐ：Move） *)
Definition replace (h : heap) (old new : nat) : heap :=
  let p := prv h old in
  let n := nxt h old in
  let d := dp h old in
  let h1 := set_all h new p n d in
  let h2 := if Nat.eq_dec p 0 then h1 else set_next h1 p new in
  let h3 := if Nat.eq_dec n 0 then h2 else set_prev h2 n new in
  set_all h3 old 0 0 0.

Theorem replace_repr : forall pre x dx post h y,
  repr h (pre ++ (x, dx) :: post) -> y <> 0 -> ~ In y (ids (pre ++ (x, dx) :: post)) ->
  repr (replace h x y) (pre ++ (y, dx) :: post) /\ replace h x y x = (0, 0, 0).
Proof.
  intros pre x dx post h y [Hc Hnd] Hy0 Hynin.
  unfold ids in Hnd, Hynin. rewrite map_app in Hnd, Hynin. simpl in Hnd, Hynin.
  rewrite in_app_iff in Hynin. simpl in Hynin.
  pose proof (NoDup_remove_2 _ _ _ Hnd) as Hxnin. pose proof (NoDup_remove_1 _ _ _ Hnd) as Hnd1.
  rewrite in_app_iff in Hxnin.
  apply chain_split in Hc as [Hpre Hc]. simpl in Hc.
  destruct Hc as (Hx0 & Hxp & Hxn & Hxd & Hct).
  set (p := last_id 0 pre) in *. set (n := head_id post) in *.
  assert (Pin : p <> 0 -> In p (ids pre)).
  { intro H0. destruct pre as [|z pre']; [exfalso; apply H0; reflexivity|]. apply last_id_in. congruence. }
  assert (Nin : n <> 0 -> In n (ids post)).
  { unfold n. destruct post as [|[a ad] post]; simpl; [congruence|auto]. }
  assert (Hpx : p <> x) by (intro E; destruct (Nat.eq_dec p 0); [congruence|]; apply Hxnin; left; rewrite <- E; auto).
  assert (Hnx : n <> x) by (intro E; destruct (Nat.eq_dec n 0); [congruence|]; apply Hxnin; right; rewrite <- E; auto).
  assert (Hpy : p <> y) by (intro E; destruct (Nat.eq_dec p 0); [congruence|]; apply Hynin; left; rewrite <- E; auto).
  assert (Hny : n <> y) by (intro E; destruct (Nat.eq_dec n 0); [congruence|]; apply Hynin; right; right; rewrite <- E; auto).
  assert (Hxy : x <> y) by (intro E; apply Hynin; auto).
  assert (Hpn : p <> 0 -> p <> n).
  { intros Hp0 E. apply (nodup_disj (ids pre) (ids post) p); auto. rewrite E. apply Nin. congruence. }
  set (h' := replace h x y).
  assert (Cx : h' x = (0, 0, 0)) by (unfold h', replace; cells).
  assert (Cy : h' y = (p, n, dx)).
  { unfold h', replace. rewrite Hxp, Hxn, Hxd. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  assert (Cp : p <> 0 -> h' p = (prv h p, y, dp h p)).
  { intro. unfold h', replace. rewrite Hxp, Hxn. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  assert (Cn : n <> 0 -> h' n = (y, nxt h n, dp h n)).
  { intro. unfold h', replace. rewrite Hxp, Hxn. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  assert (Co : forall j, j <> p -> j <> n -> j <> x -> j <> y -> h' j = h j).
  { intros. unfold h', replace. rewrite Hxp, Hxn. destruct (Nat.eq_dec p 0); destruct (Nat.eq_dec n 0); cells.
    all: try (exfalso; apply Hpn; congruence). }
  split; [|exact Cx]. split.
  2:{ unfold ids. rewrite map_app. simpl. apply NoDup_insert; auto. rewrite in_app_iff. tauto. }
  apply chain_split. split.
  - eapply pre_relink; eauto.
    + eapply NoDup_app_remove_r. eauto.
    + intros j Hj Hjp. apply Co; auto.
      * intro E. rewrite E in Hj. apply (nodup_disj (ids pre) (ids post) n); auto.
        apply Nin. eapply chainx_ids_nonzero; eauto.
      * intro E. rewrite E in Hj. auto.
      * intro E. rewrite E in Hj. auto.
    + intro Hne. fold p. assert (p <> 0) by (eapply chainx_nonzero; eauto).
      unfold prv, nxt, dp. rewrite Cp by auto. simpl. auto.
  - fold p. simpl. unfold prv at 1, nxt at 1, dp at 1. rewrite Cy. simpl. repeat split; auto.
    destruct post as [|[a ad] post]; simpl in *; auto.
    destruct Hct as (Ha0 & Hap & Han & Had & Hrest).
    assert (Ena : n = a) by reflexivity.
    pose proof (Cn ltac:(rewrite Ena; exact Ha0)) as Ca. rewrite Ena in Ca.
    unfold prv, nxt, dp in *. rewrite Ca. simpl. repeat split; auto.
    eapply chain_frame; [|exact Hrest]. intros j Hj. apply Co.
    + intro E. rewrite E in Hj. destruct (Nat.eq_dec p 0) as [P0|P0].
      * rewrite P0 in Hj. eapply chain_ids_nonzero; eauto.
      * apply (nodup_disj (ids pre) (ids ((a, ad) :: post)) p); auto. simpl. auto.
    + intro E. rewrite E in Hj. apply NoDup_app_remove_l in Hnd1. inversion Hnd1. auto.
    + intro E. rewrite E in Hj. auto.
    + intro E. rewrite E in Hj. auto.
Qed.
