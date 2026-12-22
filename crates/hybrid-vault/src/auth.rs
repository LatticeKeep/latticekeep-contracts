use soroban_sdk::auth::Context;
use soroban_sdk::crypto::Hash;
use soroban_sdk::xdr::FromXdr;
use soroban_sdk::{
    contractclient, symbol_short, Address, Bytes, BytesN, Env, MuxedAddress, Symbol, TryFromVal,
    Vec,
};

use crate::errors::VaultError;
use crate::policy::enforce_spend_policy;
use crate::storage::VaultDataKey;
use crate::types::{
    AuthMode, HybridRequiredConfig, SignerKind, SignerRecord, SignerRole, SignerSignature,
    VaultConfig, VaultMlDsaSigData, ED25519_SIG_LEN, INSTANCE_TTL_EXTEND_TO,
    INSTANCE_TTL_THRESHOLD, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    MLDSA87_PK_LEN, MLDSA87_SIG_LEN, PERSISTENT_TTL_EXTEND_TO, PERSISTENT_TTL_THRESHOLD,
};

#[contractclient(name = "MlDsaVerifierClient")]
pub trait MlDsaVerifier {
    fn verify(env: Env, signature_payload: Bytes, key_data: Bytes, sig_data: Bytes) -> bool;
}

enum ContextTier {
    Recovery,
    OwnerGovernance,
    TreasurySpend(Vec<(Address, Address, i128)>),
}

fn classify_contexts(env: &Env, auth_contexts: &Vec<Context>) -> Result<ContextTier, VaultError> {
    if auth_contexts.is_empty() {
        return Err(VaultError::EmptyAuthContexts);
    }

    let self_addr = env.current_contract_address();
    let mut is_self_call = false;
    let mut self_fn_name: Option<Symbol> = None;
    let mut transfers: Vec<(Address, Address, i128)> = Vec::new(env);

    for ctx in auth_contexts.iter() {
        match ctx {
            Context::Contract(cc) => {
                if cc.contract == self_addr {
                    is_self_call = true;
                    self_fn_name = Some(cc.fn_name.clone());
                } else {
                    if is_self_call {
                        return Err(VaultError::MixedContextTier);
                    }
                    if cc.fn_name != symbol_short!("transfer") {
                        return Err(VaultError::UnauthorizedContext);
                    }
                    if cc.args.len() != 3 {
                        return Err(VaultError::UnauthorizedContext);
                    }

                    let from = Address::try_from_val(env, &cc.args.get(0).unwrap())
                        .map_err(|_| VaultError::UnauthorizedContext)?;
                    if from != self_addr {
                        return Err(VaultError::UnauthorizedContext);
                    }

                    let arg_to = cc.args.get(1).unwrap();
                    let to: Address = if let Ok(muxed) = MuxedAddress::try_from_val(env, &arg_to) {
                        muxed.address()
                    } else {
                        Address::try_from_val(env, &arg_to)
                            .map_err(|_| VaultError::UnauthorizedContext)?
                    };

                    let amount = i128::try_from_val(env, &cc.args.get(2).unwrap())
                        .map_err(|_| VaultError::UnauthorizedContext)?;
                    if amount <= 0 {
                        return Err(VaultError::InvalidTransferAmount);
                    }

                    transfers.push_back((cc.contract.clone(), to, amount));
                }
            }
            _ => return Err(VaultError::UnauthorizedContext),
        }
    }

    if is_self_call {
        if auth_contexts.len() != 1 {
            return Err(VaultError::MixedContextTier);
        }
        let fn_name = self_fn_name.unwrap();
        if fn_name == Symbol::new(env, "propose_recovery") {
            return Ok(ContextTier::Recovery);
        }
        if fn_name == Symbol::new(env, "propose_action")
            || fn_name == Symbol::new(env, "cancel_proposal")
            || fn_name == Symbol::new(env, "veto_recovery")
        {
            return Ok(ContextTier::OwnerGovernance);
        }
        return Err(VaultError::UnauthorizedContext);
    }

    if transfers.is_empty() {
        return Err(VaultError::EmptyAuthContexts);
    }
    Ok(ContextTier::TreasurySpend(transfers))
}

pub fn check_auth(
    env: &Env,
    signature_payload: &Hash<32>,
    signatures: &Vec<SignerSignature>,
    auth_contexts: &Vec<Context>,
) -> Result<(), VaultError> {
    let config: VaultConfig = env.storage().instance().get(&VaultDataKey::Config).unwrap();

    let tier = classify_contexts(env, auth_contexts)?;

    let expected_role = match &tier {
        ContextTier::Recovery => SignerRole::Guardian,
        ContextTier::OwnerGovernance | ContextTier::TreasurySpend(_) => SignerRole::Owner,
    };

    if signatures.is_empty() {
        return Err(VaultError::EmptySignatures);
    }

    let payload_bytes: Bytes = signature_payload.to_bytes().into();
    let mut ed25519_count: u32 = 0;
    let mut mldsa_count: u32 = 0;
    let mut prev_id: Option<BytesN<32>> = None;

    for sig in signatures.iter() {
        if let Some(ref prev) = prev_id {
            if sig.signer_id.to_array() <= prev.to_array() {
                return Err(VaultError::DuplicateOrUnsortedSigner);
            }
        }
        prev_id = Some(sig.signer_id.clone());

        let signer_key = VaultDataKey::Signer(sig.signer_id.clone());
        let record: SignerRecord = env
            .storage()
            .persistent()
            .get(&signer_key)
            .ok_or(VaultError::UnknownSigner)?;
        env.storage().persistent().extend_ttl(
            &signer_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );

        if record.role != expected_role {
            return Err(VaultError::RoleMismatch);
        }

        match record.kind {
            SignerKind::Ed25519 => {
                if sig.sig_data.len() != ED25519_SIG_LEN {
                    return Err(VaultError::InvalidEd25519SigLength);
                }
                let ed_sig: BytesN<64> = sig
                    .sig_data
                    .clone()
                    .try_into()
                    .map_err(|_| VaultError::InvalidEd25519SigLength)?;
                env.crypto()
                    .ed25519_verify(&sig.signer_id, &payload_bytes, &ed_sig);
                ed25519_count = ed25519_count
                    .checked_add(1)
                    .ok_or(VaultError::ArithmeticOverflow)?;
            }
            SignerKind::MlDsa44 | SignerKind::MlDsa65 | SignerKind::MlDsa87 => {
                let decoded = VaultMlDsaSigData::from_xdr(env, &sig.sig_data)
                    .map_err(|_| VaultError::MlDsaVerificationFailed)?;

                let valid_lengths = match record.kind {
                    SignerKind::MlDsa44 => {
                        decoded.public_key.len() == MLDSA44_PK_LEN
                            && decoded.signature.len() == MLDSA44_SIG_LEN
                    }
                    SignerKind::MlDsa65 => {
                        decoded.public_key.len() == MLDSA65_PK_LEN
                            && decoded.signature.len() == MLDSA65_SIG_LEN
                    }
                    SignerKind::MlDsa87 => {
                        decoded.public_key.len() == MLDSA87_PK_LEN
                            && decoded.signature.len() == MLDSA87_SIG_LEN
                    }
                    _ => false,
                };
                if !valid_lengths {
                    return Err(VaultError::MlDsaKindMismatch);
                }

                let key_data_bytes: Bytes = sig.signer_id.to_bytes();
                let verified = MlDsaVerifierClient::new(env, &config.verifier).verify(
                    &payload_bytes,
                    &key_data_bytes,
                    &sig.sig_data,
                );
                if !verified {
                    return Err(VaultError::MlDsaVerificationFailed);
                }
                mldsa_count = mldsa_count
                    .checked_add(1)
                    .ok_or(VaultError::ArithmeticOverflow)?;
            }
        }
    }

    match &tier {
        ContextTier::Recovery => {
            if !config.guardian_config.enabled {
                return Err(VaultError::RecoveryDisabled);
            }
            let total = ed25519_count
                .checked_add(mldsa_count)
                .ok_or(VaultError::ArithmeticOverflow)?;
            if total < config.guardian_config.threshold {
                return Err(VaultError::InsufficientGuardianThreshold);
            }
            if mldsa_count < 1 {
                return Err(VaultError::MissingMlDsaGuardian);
            }
        }
        ContextTier::OwnerGovernance | ContextTier::TreasurySpend(_) => match &config.auth_mode {
            AuthMode::HybridRequired(HybridRequiredConfig {
                min_ed25519,
                min_mldsa,
            }) => {
                if ed25519_count < *min_ed25519 {
                    return Err(VaultError::InsufficientEd25519Threshold);
                }
                if mldsa_count < *min_mldsa {
                    return Err(VaultError::InsufficientMlDsaThreshold);
                }
            }
            AuthMode::PostQuantumOnly(pq) => {
                if mldsa_count < pq.min_mldsa {
                    return Err(VaultError::InsufficientMlDsaThreshold);
                }
            }
        },
    }

    if let ContextTier::TreasurySpend(transfers) = tier {
        for transfer in transfers.iter() {
            let (asset, destination, amount) = transfer;
            enforce_spend_policy(env, &asset, &destination, amount)?;
        }
    }

    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    Ok(())
}
