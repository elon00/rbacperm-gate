import LeanVerify.Correctness
namespace LeanVerify
def rbacperm_gateInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (rbacperm_gateMint rbacperm_gateInit 2 (2 * rbacperm_gateUnitCostWei)).isSome = true := by decide
example : rbacperm_gateMint { rbacperm_gateInit with locked := 2 } 1 rbacperm_gateUnitCostWei = none := by decide
example : rbacperm_gateAcceptOwner rbacperm_gateInit 0 = none := by decide
end LeanVerify
