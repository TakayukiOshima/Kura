(** 主な定理が公理（Axiom・Admitted）に頼っていないことを確かめる（check.sh が出力を検査する） *)
From Kura Require Import CdtList CdtLinks Fastpath Rights VirCap.
Print Assumptions CdtList.insert_child_wf.
Print Assumptions CdtList.unlink_wf.
Print Assumptions CdtList.replace_wf.
Print Assumptions CdtList.revoke_step_leaf.
Print Assumptions CdtList.revoke_result.
Print Assumptions CdtList.revoke_complete.
Print Assumptions CdtList.revoke_wf.
Print Assumptions CdtLinks.insert_child_repr.
Print Assumptions CdtLinks.unlink_repr.
Print Assumptions CdtLinks.replace_repr.
Print Assumptions Fastpath.fast_restores.
Print Assumptions Fastpath.fast_is_highest.
Print Assumptions Fastpath.fast_eq_slow.
Print Assumptions Fastpath.slow_restores_when_alone.
Print Assumptions Fastpath.fast_tie.
Print Assumptions Rights.chain_rights_subset.
Print Assumptions Rights.chain_badge_fixed.
Print Assumptions Rights.chain_badge_first.
Print Assumptions VirCap.cap_derive_spec.
Print Assumptions VirCap.cap_derive_fields.
Print Assumptions VirCap.impl_chain_some.
Print Assumptions VirCap.impl_chain_rights_subset.
Print Assumptions VirCap.impl_chain_badge_fixed.
Print Assumptions VirCap.impl_badge_only_when_allowed.
