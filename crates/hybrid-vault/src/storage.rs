use soroban_sdk::{contracttype, Address, BytesN};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaultDataKey {
    Config,
    SignerIds,

    Signer(BytesN<32>),
    AssetPolicy(Address),
    Allowlist(Address, Address),
    SpendWindow(Address),
    Proposal(u64),
    Recovery(u64),
}
