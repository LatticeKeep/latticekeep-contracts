#![no_std]

use soroban_sdk::contract;

mod errors;
mod events;
mod types;

#[cfg(test)]
mod test;

pub use errors::VerifierError;
pub use events::VerifierInitialized;
pub use types::{
    MlDsaSignatureData, VerifierDataKey, INSTANCE_TTL_EXTEND_TO, INSTANCE_TTL_THRESHOLD,
    KEY_HASH_LEN, MAX_CONTEXT_LEN, MIN_CONTEXT_LEN, MLDSA44_PK_LEN, MLDSA44_SIG_LEN,
    MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
};

#[contract]
pub struct MlDsaVerifier;
