use soroban_sdk::{BytesN, Env, Vec};

use crate::errors::VaultError;
use crate::events::{
    RecoveryExecuted, RecoveryProposed, RecoveryVetoed, SignerAdded, SignerRemoved,
};
use crate::storage::VaultDataKey;
use crate::types::{
    AuthMode, GuardianConfig, HybridRequiredConfig, InitialSigner, PostQuantumOnlyConfig,
    ProposalStatus, RecoveryRecord, SignerKind, SignerRecord, SignerRole, VaultConfig,
    INSTANCE_TTL_EXTEND_TO, INSTANCE_TTL_THRESHOLD, MAX_SIGNERS, PERSISTENT_TTL_EXTEND_TO,
    PERSISTENT_TTL_THRESHOLD,
};

pub fn propose_recovery(
    env: &Env,
    new_owners: Vec<InitialSigner>,
    new_auth_mode: AuthMode,
) -> Result<u64, VaultError> {
    env.current_contract_address().require_auth();

    let mut config: VaultConfig = env.storage().instance().get(&VaultDataKey::Config).unwrap();

    if !config.guardian_config.enabled {
        return Err(VaultError::RecoveryDisabled);
    }

    validate_recovery_params(&new_owners, &new_auth_mode, &config.guardian_config)?;

    let now = env.ledger().sequence();
    let execute_after = now
        .checked_add(config.guardian_config.delay_ledgers)
        .ok_or(VaultError::ArithmeticOverflow)?;
    let grace = config.proposal_grace_ledgers;
    let expires_at = execute_after
        .checked_add(grace)
        .ok_or(VaultError::ArithmeticOverflow)?;

    let id = config.next_recovery_id;
    config.next_recovery_id = id.checked_add(1).ok_or(VaultError::ArithmeticOverflow)?;

    let record = RecoveryRecord {
        id,
        new_owners,
        new_auth_mode,
        proposed_ledger: now,
        execute_after_ledger: execute_after,
        expires_at_ledger: expires_at,
        status: ProposalStatus::Pending,
    };

    let key = VaultDataKey::Recovery(id);
    env.storage().persistent().set(&key, &record);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
    env.storage().instance().set(&VaultDataKey::Config, &config);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    RecoveryProposed {
        recovery_id: id,
        execute_after,
        expires_at,
    }
    .publish(env);

    Ok(id)
}

pub fn veto_recovery(env: &Env, recovery_id: u64) -> Result<(), VaultError> {
    env.current_contract_address().require_auth();

    let key = VaultDataKey::Recovery(recovery_id);
    let mut record: RecoveryRecord = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(VaultError::RecoveryNotFound)?;

    if record.status != ProposalStatus::Pending {
        return Err(VaultError::ProposalNotPending);
    }

    record.status = ProposalStatus::Cancelled;
    env.storage().persistent().set(&key, &record);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    RecoveryVetoed { recovery_id }.publish(env);

    Ok(())
}

pub fn execute_recovery(env: &Env, recovery_id: u64) -> Result<(), VaultError> {
    let key = VaultDataKey::Recovery(recovery_id);
    let mut record: RecoveryRecord = env
        .storage()
        .persistent()
        .get(&key)
        .ok_or(VaultError::RecoveryNotFound)?;

    if record.status != ProposalStatus::Pending {
        return Err(VaultError::ProposalNotPending);
    }

    let now = env.ledger().sequence();
    if now < record.execute_after_ledger {
        return Err(VaultError::TimelockNotElapsed);
    }
    if now > record.expires_at_ledger {
        return Err(VaultError::ProposalExpired);
    }

    let mut config: VaultConfig = env.storage().instance().get(&VaultDataKey::Config).unwrap();
    let signer_ids: Vec<BytesN<32>> = env
        .storage()
        .instance()
        .get(&VaultDataKey::SignerIds)
        .unwrap();

    for id in signer_ids.iter() {
        let signer_key = VaultDataKey::Signer(id.clone());
        let sr: SignerRecord = env.storage().persistent().get(&signer_key).unwrap();
        if sr.role == SignerRole::Owner {
            env.storage().persistent().remove(&signer_key);
            SignerRemoved {
                signer_id: id.clone(),
                role: SignerRole::Owner,
            }
            .publish(env);
        }
    }

    let mut new_ids: Vec<BytesN<32>> = Vec::new(env);
    for id in signer_ids.iter() {
        let signer_key = VaultDataKey::Signer(id.clone());
        if env.storage().persistent().has(&signer_key) {
            new_ids.push_back(id);
        }
    }

    let mut new_owner_count: u32 = 0;
    for signer in record.new_owners.iter() {
        let sr = SignerRecord {
            id: signer.id.clone(),
            kind: signer.kind,
            role: signer.role,
            added_ledger: now,
        };
        let signer_key = VaultDataKey::Signer(signer.id.clone());
        env.storage().persistent().set(&signer_key, &sr);
        env.storage().persistent().extend_ttl(
            &signer_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );
        new_ids.push_back(signer.id.clone());
        new_owner_count += 1;

        SignerAdded {
            signer_id: signer.id.clone(),
            kind: signer.kind,
            role: signer.role,
        }
        .publish(env);
    }

    config.auth_mode = record.new_auth_mode.clone();
    record.status = ProposalStatus::Executed;

    env.storage().persistent().set(&key, &record);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
    env.storage().instance().set(&VaultDataKey::Config, &config);
    env.storage()
        .instance()
        .set(&VaultDataKey::SignerIds, &new_ids);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    RecoveryExecuted {
        recovery_id,
        new_owner_count,
    }
    .publish(env);

    Ok(())
}

fn validate_recovery_params(
    new_owners: &Vec<InitialSigner>,
    new_auth_mode: &AuthMode,
    guardian_config: &GuardianConfig,
) -> Result<(), VaultError> {
    if !guardian_config.enabled {
        return Err(VaultError::RecoveryDisabled);
    }

    if new_owners.is_empty() || new_owners.len() > MAX_SIGNERS {
        return Err(VaultError::TooManySigners);
    }

    let mut ed_count: u32 = 0;
    let mut pq_count: u32 = 0;

    for i in 0..new_owners.len() {
        let signer = new_owners.get(i).unwrap();
        if signer.role != SignerRole::Owner {
            return Err(VaultError::RoleMismatch);
        }
        for j in 0..i {
            let other = new_owners.get(j).unwrap();
            if signer.id == other.id {
                return Err(VaultError::DuplicateSigner);
            }
        }
        match signer.kind {
            SignerKind::Ed25519 => ed_count += 1,
            _ => pq_count += 1,
        }
    }

    match new_auth_mode {
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519,
            min_mldsa,
        }) => {
            if *min_ed25519 < 1 || *min_mldsa < 1 {
                return Err(VaultError::InvalidThreshold);
            }
            if ed_count < *min_ed25519 || pq_count < *min_mldsa {
                return Err(VaultError::LockoutPrevented);
            }
        }
        AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa }) => {
            if *min_mldsa < 1 {
                return Err(VaultError::InvalidThreshold);
            }
            if pq_count < *min_mldsa {
                return Err(VaultError::LockoutPrevented);
            }
        }
    }

    Ok(())
}
