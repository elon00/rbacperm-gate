import LeanVerify.Transitions
namespace LeanVerify
def rbacperm_gateSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= rbacperm_gateMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
