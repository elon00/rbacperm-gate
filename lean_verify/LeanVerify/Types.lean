-- Grounded in rbacperm-gate (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol)
namespace LeanVerify
def rbacperm_gateUnitCostWei : Nat := 100000
def rbacperm_gateMaxCap : Nat := 10000
def rbacperm_gateDecimals : Nat := 18
inductive RbacpermGateErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
