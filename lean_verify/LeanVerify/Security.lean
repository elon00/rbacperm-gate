import LeanVerify.Invariants
namespace LeanVerify
theorem rbacperm_gate_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : rbacperm_gateMint st amt val = none := by
  simp [rbacperm_gateMint, hLock]

theorem rbacperm_gate_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * rbacperm_gateUnitCostWei) : rbacperm_gateMint st amt val = none := by
  unfold rbacperm_gateMint
  simp [Nat.not_le_of_lt hUnder]

theorem rbacperm_gate_zero_owner_rejected (st : ContractState) :
    rbacperm_gateAcceptOwner st 0 = none := by
  simp [rbacperm_gateAcceptOwner]
end LeanVerify
