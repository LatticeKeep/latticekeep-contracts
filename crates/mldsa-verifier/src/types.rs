use soroban_sdk::{contracttype, Bytes};

pub const KEY_HASH_LEN: u32 = 32;
pub const MIN_CONTEXT_LEN: u32 = 1;
pub const MAX_CONTEXT_LEN: u32 = 64;

pub const MLDSA44_PK_LEN: u32 = 1312;
pub const MLDSA44_SIG_LEN: u32 = 2420;
pub const MLDSA65_PK_LEN: u32 = 1952;
pub const MLDSA65_SIG_LEN: u32 = 3309;
pub const MLDSA87_PK_LEN: u32 = 2592;
pub const MLDSA87_SIG_LEN: u32 = 4627;

pub const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
pub const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifierDataKey {
    Context,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsaSignatureData {
    pub public_key: Bytes,
    pub signature: Bytes,
}
