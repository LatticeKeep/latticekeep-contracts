#![no_std]

use soroban_sdk::xdr::FromXdr;
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env, Vec};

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

#[contractimpl]
impl MlDsaVerifier {
    pub fn __constructor(env: Env, context: Bytes) -> Result<(), VerifierError> {
        let len = context.len();
        if !(MIN_CONTEXT_LEN..=MAX_CONTEXT_LEN).contains(&len) {
            return Err(VerifierError::InvalidContextLength);
        }

        env.storage()
            .instance()
            .set(&VerifierDataKey::Context, &context);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        VerifierInitialized { context }.publish(&env);

        Ok(())
    }

    pub fn context(env: Env) -> Result<Bytes, VerifierError> {
        let ctx: Bytes = env
            .storage()
            .instance()
            .get(&VerifierDataKey::Context)
            .ok_or(VerifierError::NotInitialized)?;
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
        Ok(ctx)
    }

    pub fn verify(
        env: Env,
        signature_payload: Bytes,
        key_data: Bytes,
        sig_data: Bytes,
    ) -> Result<bool, VerifierError> {
        if key_data.len() != KEY_HASH_LEN {
            return Err(VerifierError::InvalidKeyDataLength);
        }

        let decoded = MlDsaSignatureData::from_xdr(&env, &sig_data)
            .map_err(|_| VerifierError::MalformedSignatureData)?;

        let pk_len = decoded.public_key.len();
        let sig_len = decoded.signature.len();

        enum MlDsaLevel {
            L44,
            L65,
            L87,
        }

        let level = match (pk_len, sig_len) {
            (MLDSA44_PK_LEN, MLDSA44_SIG_LEN) => MlDsaLevel::L44,
            (MLDSA65_PK_LEN, MLDSA65_SIG_LEN) => MlDsaLevel::L65,
            (MLDSA87_PK_LEN, MLDSA87_SIG_LEN) => MlDsaLevel::L87,
            _ => return Err(VerifierError::InvalidKeyOrSignatureLength),
        };

        let pk_hash: Bytes = env.crypto().sha256(&decoded.public_key).to_bytes().into();
        if pk_hash != key_data {
            return Ok(false);
        }

        let ctx: Bytes = env
            .storage()
            .instance()
            .get(&VerifierDataKey::Context)
            .ok_or(VerifierError::NotInitialized)?;
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        match level {
            MlDsaLevel::L44 => {
                let pk: BytesN<1312> = decoded
                    .public_key
                    .try_into()
                    .map_err(|_| VerifierError::InvalidKeyOrSignatureLength)?;
                let sig: BytesN<2420> = decoded
                    .signature
                    .try_into()
                    .map_err(|_| VerifierError::InvalidKeyOrSignatureLength)?;
                env.crypto()
                    .ml_dsa_44_verify(&pk, &signature_payload, &sig, &ctx);
            }
            MlDsaLevel::L65 => {
                let pk: BytesN<1952> = decoded
                    .public_key
                    .try_into()
                    .map_err(|_| VerifierError::InvalidKeyOrSignatureLength)?;
                let sig: BytesN<3309> = decoded
                    .signature
                    .try_into()
                    .map_err(|_| VerifierError::InvalidKeyOrSignatureLength)?;
                env.crypto()
                    .ml_dsa_65_verify(&pk, &signature_payload, &sig, &ctx);
            }
            MlDsaLevel::L87 => {
                let pk: BytesN<2592> = decoded
                    .public_key
                    .try_into()
                    .map_err(|_| VerifierError::InvalidKeyOrSignatureLength)?;
                let sig: BytesN<4627> = decoded
                    .signature
                    .try_into()
                    .map_err(|_| VerifierError::InvalidKeyOrSignatureLength)?;
                env.crypto()
                    .ml_dsa_87_verify(&pk, &signature_payload, &sig, &ctx);
            }
        }

        Ok(true)
    }

    pub fn canonicalize_key(env: Env, key_data: Bytes) -> Result<Bytes, VerifierError> {
        let _ = &env;
        if key_data.len() != KEY_HASH_LEN {
            return Err(VerifierError::InvalidKeyDataLength);
        }
        Ok(key_data)
    }

    pub fn batch_canonicalize_key(
        env: Env,
        key_data: Vec<Bytes>,
    ) -> Result<Vec<Bytes>, VerifierError> {
        let _ = &env;
        for item in key_data.iter() {
            if item.len() != KEY_HASH_LEN {
                return Err(VerifierError::InvalidKeyDataLength);
            }
        }
        Ok(key_data)
    }
}
