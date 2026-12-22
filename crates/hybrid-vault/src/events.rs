use soroban_sdk::{contractevent, Address, BytesN};

use crate::types::{AuthMode, SignerKind, SignerRole};

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultInitialized {
    pub verifier: Address,
    pub owner_count: u32,
    pub guardian_count: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendAuthorized {
    #[topic]
    pub asset: Address,
    #[topic]
    pub destination: Address,
    pub amount: i128,
    pub window_spent: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalCreated {
    #[topic]
    pub proposal_id: u64,
    pub execute_after: u32,
    pub expires_at: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalExecuted {
    #[topic]
    pub proposal_id: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalCancelled {
    #[topic]
    pub proposal_id: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerAdded {
    #[topic]
    pub signer_id: BytesN<32>,
    pub kind: SignerKind,
    pub role: SignerRole,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerRemoved {
    #[topic]
    pub signer_id: BytesN<32>,
    pub role: SignerRole,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthModeUpdated {
    pub mode: AuthMode,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetPolicyUpdated {
    #[topic]
    pub asset: Address,
    pub limit: i128,
    pub window_ledgers: u32,
    pub allowlist_enabled: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetPolicyRemoved {
    #[topic]
    pub asset: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowlistUpdated {
    #[topic]
    pub asset: Address,
    #[topic]
    pub destination: Address,
    pub allowed: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimelockConfigUpdated {
    pub timelock_ledgers: u32,
    pub proposal_grace_ledgers: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardianConfigUpdated {
    pub enabled: bool,
    pub threshold: u32,
    pub delay_ledgers: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryProposed {
    #[topic]
    pub recovery_id: u64,
    pub execute_after: u32,
    pub expires_at: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryVetoed {
    #[topic]
    pub recovery_id: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryExecuted {
    #[topic]
    pub recovery_id: u64,
    pub new_owner_count: u32,
}
