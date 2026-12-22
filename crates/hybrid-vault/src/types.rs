use soroban_sdk::{contracttype, Address, Bytes, BytesN, Vec};

pub const MAX_SIGNERS: u32 = 16;
pub const MAX_INITIAL_POLICIES: u32 = 8;
pub const MAX_INITIAL_ALLOWLIST_PER_ASSET: u32 = 16;
pub const ED25519_SIG_LEN: u32 = 64;
pub const MIN_TIMELOCK_LEDGERS: u32 = 1;
pub const MIN_PROPOSAL_GRACE_LEDGERS: u32 = 10;

pub const MLDSA44_PK_LEN: u32 = 1312;
pub const MLDSA44_SIG_LEN: u32 = 2420;
pub const MLDSA65_PK_LEN: u32 = 1952;
pub const MLDSA65_SIG_LEN: u32 = 3309;
pub const MLDSA87_PK_LEN: u32 = 2592;
pub const MLDSA87_SIG_LEN: u32 = 4627;

pub const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
pub const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
pub const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SignerKind {
    Ed25519 = 0,
    MlDsa44 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SignerRole {
    Owner = 0,
    Guardian = 1,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialSigner {
    pub id: BytesN<32>,
    pub kind: SignerKind,
    pub role: SignerRole,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerRecord {
    pub id: BytesN<32>,
    pub kind: SignerKind,
    pub role: SignerRole,
    pub added_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridRequiredConfig {
    pub min_ed25519: u32,
    pub min_mldsa: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PostQuantumOnlyConfig {
    pub min_mldsa: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthMode {
    HybridRequired(HybridRequiredConfig),
    PostQuantumOnly(PostQuantumOnlyConfig),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardianConfig {
    pub enabled: bool,
    pub threshold: u32,
    pub delay_ledgers: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub verifier: Address,
    pub auth_mode: AuthMode,
    pub timelock_ledgers: u32,
    pub proposal_grace_ledgers: u32,
    pub guardian_config: GuardianConfig,
    pub next_proposal_id: u64,
    pub next_recovery_id: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetPolicy {
    pub limit: i128,
    pub window_ledgers: u32,
    pub allowlist_enabled: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialAssetPolicy {
    pub asset: Address,
    pub policy: AssetPolicy,
    pub allowlist: Vec<Address>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendWindowState {
    pub window_id: u64,
    pub spent: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProposalAction {
    AddSigner(InitialSigner),
    RemoveSigner(BytesN<32>),
    UpdateAuthMode(AuthMode),
    SetAssetPolicy(Address, AssetPolicy),
    RemoveAssetPolicy(Address),
    SetAllowlist(Address, Address, bool),
    UpdateTimelockConfig(u32, u32),
    UpdateGuardianConfig(GuardianConfig),
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProposalStatus {
    Pending = 0,
    Executed = 1,
    Cancelled = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalRecord {
    pub id: u64,
    pub action: ProposalAction,
    pub proposed_ledger: u32,
    pub execute_after_ledger: u32,
    pub expires_at_ledger: u32,
    pub status: ProposalStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRecord {
    pub id: u64,
    pub new_owners: Vec<InitialSigner>,
    pub new_auth_mode: AuthMode,
    pub proposed_ledger: u32,
    pub execute_after_ledger: u32,
    pub expires_at_ledger: u32,
    pub status: ProposalStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerSignature {
    pub signer_id: BytesN<32>,
    pub sig_data: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultMlDsaSigData {
    pub public_key: Bytes,
    pub signature: Bytes,
}
