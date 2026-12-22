use soroban_sdk::{BytesN, Env, Vec};

use crate::errors::VaultError;
use crate::events::{
    AllowlistUpdated, AssetPolicyRemoved, AssetPolicyUpdated, AuthModeUpdated,
    GuardianConfigUpdated, ProposalCancelled, ProposalCreated, ProposalExecuted, SignerAdded,
    SignerRemoved, TimelockConfigUpdated,
};
use crate::storage::VaultDataKey;
use crate::types::{
    AuthMode, GuardianConfig, HybridRequiredConfig, PostQuantumOnlyConfig, ProposalAction,
    ProposalRecord, ProposalStatus, SignerKind, SignerRecord, SignerRole, VaultConfig,
    INSTANCE_TTL_EXTEND_TO, INSTANCE_TTL_THRESHOLD, MAX_SIGNERS, MIN_PROPOSAL_GRACE_LEDGERS,
    MIN_TIMELOCK_LEDGERS, PERSISTENT_TTL_EXTEND_TO, PERSISTENT_TTL_THRESHOLD,
};

fn count_signers_by_role_and_kind(env: &Env, signer_ids: &Vec<BytesN<32>>) -> (u32, u32, u32, u32) {
    let mut owner_ed: u32 = 0;
    let mut owner_pq: u32 = 0;
    let mut guardian_total: u32 = 0;
    let mut guardian_pq: u32 = 0;

    for id in signer_ids.iter() {
        let key = VaultDataKey::Signer(id);
        if let Some(record) = env.storage().persistent().get::<_, SignerRecord>(&key) {
            match record.role {
                SignerRole::Owner => match record.kind {
                    SignerKind::Ed25519 => owner_ed += 1,
                    _ => owner_pq += 1,
                },
                SignerRole::Guardian => {
                    guardian_total += 1;
                    if record.kind != SignerKind::Ed25519 {
                        guardian_pq += 1;
                    }
                }
            }
        }
    }

    (owner_ed, owner_pq, guardian_total, guardian_pq)
}

fn validate_auth_mode_against_counts(
    auth_mode: &AuthMode,
    owner_ed: u32,
    owner_pq: u32,
) -> Result<(), VaultError> {
    match auth_mode {
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519,
            min_mldsa,
        }) => {
            if *min_ed25519 < 1 || *min_mldsa < 1 {
                return Err(VaultError::InvalidThreshold);
            }
            if owner_ed < *min_ed25519 || owner_pq < *min_mldsa {
                return Err(VaultError::LockoutPrevented);
            }
        }
        AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa }) => {
            if *min_mldsa < 1 {
                return Err(VaultError::InvalidThreshold);
            }
            if owner_pq < *min_mldsa {
                return Err(VaultError::LockoutPrevented);
            }
        }
    }
    Ok(())
}

fn validate_guardian_config(
    config: &GuardianConfig,
    timelock_ledgers: u32,
    guardian_total: u32,
    guardian_pq: u32,
) -> Result<(), VaultError> {
    if config.enabled
        && (config.threshold < 1
            || config.delay_ledgers <= timelock_ledgers
            || guardian_total < config.threshold
            || guardian_pq < 1)
    {
        return Err(VaultError::InvalidGuardianConfig);
    }
    Ok(())
}

pub fn propose_action(env: &Env, action: ProposalAction) -> Result<u64, VaultError> {
    env.current_contract_address().require_auth();

    let mut config: VaultConfig = env.storage().instance().get(&VaultDataKey::Config).unwrap();
    let signer_ids: Vec<BytesN<32>> = env
        .storage()
        .instance()
        .get(&VaultDataKey::SignerIds)
        .unwrap();

    validate_proposal_action(env, &action, &config, &signer_ids)?;

    let now = env.ledger().sequence();
    let execute_after = now
        .checked_add(config.timelock_ledgers)
        .ok_or(VaultError::ArithmeticOverflow)?;
    let expires_at = execute_after
        .checked_add(config.proposal_grace_ledgers)
        .ok_or(VaultError::ArithmeticOverflow)?;

    let id = config.next_proposal_id;
    config.next_proposal_id = id.checked_add(1).ok_or(VaultError::ArithmeticOverflow)?;

    let record = ProposalRecord {
        id,
        action,
        proposed_ledger: now,
        execute_after_ledger: execute_after,
        expires_at_ledger: expires_at,
        status: ProposalStatus::Pending,
    };

    let proposal_key = VaultDataKey::Proposal(id);
    env.storage().persistent().set(&proposal_key, &record);
    env.storage().persistent().extend_ttl(
        &proposal_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );
    env.storage().instance().set(&VaultDataKey::Config, &config);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    ProposalCreated {
        proposal_id: id,
        execute_after,
        expires_at,
    }
    .publish(env);

    Ok(id)
}

pub fn execute_proposal(env: &Env, proposal_id: u64) -> Result<(), VaultError> {
    let proposal_key = VaultDataKey::Proposal(proposal_id);
    let mut record: ProposalRecord = env
        .storage()
        .persistent()
        .get(&proposal_key)
        .ok_or(VaultError::ProposalNotFound)?;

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
    let mut signer_ids: Vec<BytesN<32>> = env
        .storage()
        .instance()
        .get(&VaultDataKey::SignerIds)
        .unwrap();

    validate_proposal_action(env, &record.action, &config, &signer_ids)?;
    apply_action(env, &record.action, &mut config, &mut signer_ids)?;

    record.status = ProposalStatus::Executed;
    env.storage().persistent().set(&proposal_key, &record);
    env.storage().persistent().extend_ttl(
        &proposal_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );
    env.storage().instance().set(&VaultDataKey::Config, &config);
    env.storage()
        .instance()
        .set(&VaultDataKey::SignerIds, &signer_ids);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    ProposalExecuted { proposal_id }.publish(env);

    Ok(())
}

pub fn cancel_proposal(env: &Env, proposal_id: u64) -> Result<(), VaultError> {
    env.current_contract_address().require_auth();

    let proposal_key = VaultDataKey::Proposal(proposal_id);
    let mut record: ProposalRecord = env
        .storage()
        .persistent()
        .get(&proposal_key)
        .ok_or(VaultError::ProposalNotFound)?;

    if record.status != ProposalStatus::Pending {
        return Err(VaultError::ProposalNotPending);
    }

    record.status = ProposalStatus::Cancelled;
    env.storage().persistent().set(&proposal_key, &record);
    env.storage().persistent().extend_ttl(
        &proposal_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

    ProposalCancelled { proposal_id }.publish(env);

    Ok(())
}

fn validate_proposal_action(
    env: &Env,
    action: &ProposalAction,
    config: &VaultConfig,
    signer_ids: &Vec<BytesN<32>>,
) -> Result<(), VaultError> {
    match action {
        ProposalAction::AddSigner(new_signer) => {
            if signer_ids.len() >= MAX_SIGNERS {
                return Err(VaultError::TooManySigners);
            }
            for id in signer_ids.iter() {
                if id == new_signer.id {
                    return Err(VaultError::DuplicateSigner);
                }
            }
        }
        ProposalAction::RemoveSigner(signer_id) => {
            let key = VaultDataKey::Signer(signer_id.clone());
            let record: SignerRecord = env
                .storage()
                .persistent()
                .get(&key)
                .ok_or(VaultError::SignerNotFound)?;

            let (mut oe, mut op, mut gt, mut gp) = count_signers_by_role_and_kind(env, signer_ids);
            match record.role {
                SignerRole::Owner => match record.kind {
                    SignerKind::Ed25519 => oe = oe.saturating_sub(1),
                    _ => op = op.saturating_sub(1),
                },
                SignerRole::Guardian => {
                    gt = gt.saturating_sub(1);
                    if record.kind != SignerKind::Ed25519 {
                        gp = gp.saturating_sub(1);
                    }
                }
            }

            validate_auth_mode_against_counts(&config.auth_mode, oe, op)?;
            if config.guardian_config.enabled {
                validate_guardian_config(&config.guardian_config, config.timelock_ledgers, gt, gp)?;
            }
        }
        ProposalAction::UpdateAuthMode(new_mode) => {
            let (oe, op, _, _) = count_signers_by_role_and_kind(env, signer_ids);
            validate_auth_mode_against_counts(new_mode, oe, op)?;
        }
        ProposalAction::SetAssetPolicy(_, policy) => {
            if policy.limit <= 0 || policy.window_ledgers < 1 {
                return Err(VaultError::InvalidPolicy);
            }
        }
        ProposalAction::UpdateTimelockConfig(new_timelock, new_grace) => {
            if *new_timelock < MIN_TIMELOCK_LEDGERS || *new_grace < MIN_PROPOSAL_GRACE_LEDGERS {
                return Err(VaultError::InvalidTimelock);
            }
            if config.guardian_config.enabled
                && config.guardian_config.delay_ledgers <= *new_timelock
            {
                return Err(VaultError::InvalidGuardianConfig);
            }
        }
        ProposalAction::UpdateGuardianConfig(new_gc) => {
            let (_, _, gt, gp) = count_signers_by_role_and_kind(env, signer_ids);
            validate_guardian_config(new_gc, config.timelock_ledgers, gt, gp)?;
        }
        ProposalAction::RemoveAssetPolicy(_) | ProposalAction::SetAllowlist(_, _, _) => {}
    }
    Ok(())
}

fn apply_action(
    env: &Env,
    action: &ProposalAction,
    config: &mut VaultConfig,
    signer_ids: &mut Vec<BytesN<32>>,
) -> Result<(), VaultError> {
    match action {
        ProposalAction::AddSigner(new_signer) => {
            let record = SignerRecord {
                id: new_signer.id.clone(),
                kind: new_signer.kind,
                role: new_signer.role,
                added_ledger: env.ledger().sequence(),
            };
            let key = VaultDataKey::Signer(new_signer.id.clone());
            env.storage().persistent().set(&key, &record);
            env.storage().persistent().extend_ttl(
                &key,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_TTL_EXTEND_TO,
            );
            signer_ids.push_back(new_signer.id.clone());

            SignerAdded {
                signer_id: new_signer.id.clone(),
                kind: new_signer.kind,
                role: new_signer.role,
            }
            .publish(env);
        }
        ProposalAction::RemoveSigner(signer_id) => {
            let key = VaultDataKey::Signer(signer_id.clone());
            let record: SignerRecord = env
                .storage()
                .persistent()
                .get(&key)
                .ok_or(VaultError::SignerNotFound)?;
            env.storage().persistent().remove(&key);

            let mut new_ids: Vec<BytesN<32>> = Vec::new(env);
            for id in signer_ids.iter() {
                if id != *signer_id {
                    new_ids.push_back(id);
                }
            }
            *signer_ids = new_ids;

            SignerRemoved {
                signer_id: signer_id.clone(),
                role: record.role,
            }
            .publish(env);
        }
        ProposalAction::UpdateAuthMode(new_mode) => {
            config.auth_mode = new_mode.clone();
            AuthModeUpdated {
                mode: new_mode.clone(),
            }
            .publish(env);
        }
        ProposalAction::SetAssetPolicy(asset, policy) => {
            let key = VaultDataKey::AssetPolicy(asset.clone());
            env.storage().persistent().set(&key, policy);
            env.storage().persistent().extend_ttl(
                &key,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_TTL_EXTEND_TO,
            );
            AssetPolicyUpdated {
                asset: asset.clone(),
                limit: policy.limit,
                window_ledgers: policy.window_ledgers,
                allowlist_enabled: policy.allowlist_enabled,
            }
            .publish(env);
        }
        ProposalAction::RemoveAssetPolicy(asset) => {
            let key = VaultDataKey::AssetPolicy(asset.clone());
            env.storage().persistent().remove(&key);
            AssetPolicyRemoved {
                asset: asset.clone(),
            }
            .publish(env);
        }
        ProposalAction::SetAllowlist(asset, destination, allowed) => {
            let key = VaultDataKey::Allowlist(asset.clone(), destination.clone());
            if *allowed {
                env.storage().persistent().set(&key, &true);
                env.storage().persistent().extend_ttl(
                    &key,
                    PERSISTENT_TTL_THRESHOLD,
                    PERSISTENT_TTL_EXTEND_TO,
                );
            } else {
                env.storage().persistent().remove(&key);
            }
            AllowlistUpdated {
                asset: asset.clone(),
                destination: destination.clone(),
                allowed: *allowed,
            }
            .publish(env);
        }
        ProposalAction::UpdateTimelockConfig(new_timelock, new_grace) => {
            config.timelock_ledgers = *new_timelock;
            config.proposal_grace_ledgers = *new_grace;
            TimelockConfigUpdated {
                timelock_ledgers: *new_timelock,
                proposal_grace_ledgers: *new_grace,
            }
            .publish(env);
        }
        ProposalAction::UpdateGuardianConfig(new_gc) => {
            config.guardian_config = new_gc.clone();
            GuardianConfigUpdated {
                enabled: new_gc.enabled,
                threshold: new_gc.threshold,
                delay_ledgers: new_gc.delay_ledgers,
            }
            .publish(env);
        }
    }
    Ok(())
}
