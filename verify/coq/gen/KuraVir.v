(** 自動生成（tools/vir.py、LR-12）：編集しないこと。
    Tsurugi コンパイラが出した LLVM IR（tsr build --release --emit-llvm）から、カーネルの関数を N の上の関数に訳したもの。
    整数は幅 w ビットの符号なしの値（0 以上 2^w 未満）として N で表し、演算の折返しは明示する。
    None は panic（実行時の検査の失敗）か unreachable。 *)

From Coq Require Import NArith Bool.
Open Scope N_scope.

Definition shl64 (a b : N) : N := N.land (N.shiftl a b) (N.ones 64).
Definition shl32 (a b : N) : N := N.land (N.shiftl a b) (N.ones 32).
Definition shl8 (a b : N) : N := N.land (N.shiftl a b) (N.ones 8).
Definition add64 (a b : N) : N := (a + b) mod 2 ^ 64.
Definition sub64 (a b : N) : N := (a + (2 ^ 64 - b)) mod 2 ^ 64.
Definition mul64 (a b : N) : N := (a * b) mod 2 ^ 64.
Definition add_ov64 (a b : N) : N * bool := ((a + b) mod 2 ^ 64, 2 ^ 64 <=? a + b).
Definition sub_ov64 (a b : N) : N * bool := ((a + (2 ^ 64 - b)) mod 2 ^ 64, a <? b).
Definition mul_ov64 (a b : N) : N * bool := ((a * b) mod 2 ^ 64, 2 ^ 64 <=? a * b).

(** kura_kernel.object.types.Cap.new（_Tkura_kernel.object.types.Cap.new$d5010$h9612b07b5ecb5a5） *)
Definition cap_new (a1 : N) (a2 : N) (a3 : N) (a4 : N) (a5 : N) : option (N * N) :=
  let v1 := (shl64 a1 59) in
  let v2 := (N.land a2 31) in
  let v3 := (shl64 v2 54) in
  let v4 := (N.lor v1 v3) in
  let v5 := (N.land a3 63) in
  let v6 := (shl64 v5 48) in
  let v7 := (N.lor v4 v6) in
  let v8 := (N.land a4 281474976710655) in
  let v9 := (N.lor v7 v8) in
  Some (v9, a5).

(** kura_kernel.object.types.Cap.typ（_Tkura_kernel.object.types.Cap.typ$d5011$h4d8e9eb8ebb1c1c6） *)
Definition cap_typ (a1_w0 : N) (a1_w1 : N) : option (N) :=
  let v1 := (N.shiftr a1_w0 59) in
  Some v1.

(** kura_kernel.object.types.Cap.rights（_Tkura_kernel.object.types.Cap.rights$d5012$h4d8e9eb8ebb1c1c6） *)
Definition cap_rights (a1_w0 : N) (a1_w1 : N) : option (N) :=
  let v1 := (N.shiftr a1_w0 54) in
  let v2 := (N.land v1 31) in
  Some v2.

(** kura_kernel.object.types.Cap.size_bits（_Tkura_kernel.object.types.Cap.size_bits$d5013$h4d8e9eb8ebb1c1c6） *)
Definition cap_size_bits (a1_w0 : N) (a1_w1 : N) : option (N) :=
  let v1 := (N.shiftr a1_w0 48) in
  let v2 := (N.land v1 63) in
  Some v2.

(** kura_kernel.object.types.Cap.obj（_Tkura_kernel.object.types.Cap.obj$d5014$h4d8e9eb8ebb1c1c6） *)
Definition cap_obj (a1_w0 : N) (a1_w1 : N) : option (N) :=
  let v1 := (N.land a1_w0 281474976710655) in
  Some v1.

(** kura_kernel.object.types.Cap.has（_Tkura_kernel.object.types.Cap.has$d5016$h4d8e9eb8ebb1c1c6） *)
Definition cap_has (a1_w0 : N) (a1_w1 : N) (a2 : N) : option (N) :=
  match cap_rights a1_w0 a1_w1 with Some v1 => let v2 := (N.land v1 a2) in
  let v3 := (N.eqb v2 a2) in
  let v4 := (if v3 then 1 else 0) in
  Some v4 | None => None end.

(** kura_kernel.object.types.Cap.derive（_Tkura_kernel.object.types.Cap.derive$d5017$h4d8e9eb8ebb1c1c6） *)
Definition cap_derive (a1_w0 : N) (a1_w1 : N) (a2 : N) (a3_tag : N) (a3_val : N) : option (N * N) :=
  match cap_typ a1_w0 a1_w1 with Some v1 => let v2 := (N.eqb v1 5) in
  let v3 := (if v2 then 1 else 0) in
  if N.eqb v3 0 then
  match cap_typ a1_w0 a1_w1 with Some v36 => let v37 := (N.eqb v36 6) in
  let v38 := (if v37 then 1 else 0) in
  if N.eqb a3_tag 1 then
  if N.eqb v38 0 then
  match cap_typ a1_w0 a1_w1 with Some v65 => match cap_rights a1_w0 a1_w1 with Some v66 => let v67 := (N.land v66 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v68 => match cap_obj a1_w0 a1_w1 with Some v69 => match cap_new v65 v67 v68 v69 a1_w1 with Some (v70_0, v70_8) => Some (v70_0, v70_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  let v45 := (N.eqb a1_w1 0) in
  let v46 := (if v45 then 1 else 0) in
  if N.eqb v46 0 then
  match cap_typ a1_w0 a1_w1 with Some v53 => match cap_rights a1_w0 a1_w1 with Some v54 => let v55 := (N.land v54 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v56 => match cap_obj a1_w0 a1_w1 with Some v57 => match cap_new v53 v55 v56 v57 a1_w1 with Some (v58_0, v58_8) => Some (v58_0, v58_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  match cap_typ a1_w0 a1_w1 with Some v47 => match cap_rights a1_w0 a1_w1 with Some v48 => let v49 := (N.land v48 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v50 => match cap_obj a1_w0 a1_w1 with Some v51 => match cap_new v47 v49 v50 v51 a3_val with Some (v52_0, v52_8) => Some (v52_0, v52_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  if N.eqb a3_tag 0 then
  match cap_typ a1_w0 a1_w1 with Some v39 => match cap_rights a1_w0 a1_w1 with Some v40 => let v41 := (N.land v40 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v42 => match cap_obj a1_w0 a1_w1 with Some v43 => match cap_new v39 v41 v42 v43 a1_w1 with Some (v44_0, v44_8) => Some (v44_0, v44_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  None | None => None end
  else
  if N.eqb a3_tag 1 then
  let v10 := (N.eqb a1_w1 0) in
  let v11 := (if v10 then 1 else 0) in
  if N.eqb v11 0 then
  match cap_typ a1_w0 a1_w1 with Some v18 => match cap_rights a1_w0 a1_w1 with Some v19 => let v20 := (N.land v19 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v21 => match cap_obj a1_w0 a1_w1 with Some v22 => match cap_new v18 v20 v21 v22 a1_w1 with Some (v23_0, v23_8) => Some (v23_0, v23_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  match cap_typ a1_w0 a1_w1 with Some v12 => match cap_rights a1_w0 a1_w1 with Some v13 => let v14 := (N.land v13 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v15 => match cap_obj a1_w0 a1_w1 with Some v16 => match cap_new v12 v14 v15 v16 a3_val with Some (v17_0, v17_8) => Some (v17_0, v17_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  if N.eqb a3_tag 0 then
  match cap_typ a1_w0 a1_w1 with Some v4 => match cap_rights a1_w0 a1_w1 with Some v5 => let v6 := (N.land v5 a2) in
  match cap_size_bits a1_w0 a1_w1 with Some v7 => match cap_obj a1_w0 a1_w1 with Some v8 => match cap_new v4 v6 v7 v8 a1_w1 with Some (v9_0, v9_8) => Some (v9_0, v9_8) | None => None end | None => None end | None => None end | None => None end | None => None end
  else
  None | None => None end.
