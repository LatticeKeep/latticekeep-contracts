#![no_std]

use soroban_sdk::auth::{Context, CustomAccountInterface};
use soroban_sdk::crypto::Hash;
use soroban_sdk::{contract, contractimpl, Address, BytesN, Env, Vec};

pub mod auth;
pub mod errors;
pub mod events;
pub mod governance;
pub mod policy;
pub mod recovery;
pub mod storage;
pub mod types;

use errors::VaultError;
use events::VaultInitialized;
use storage::VaultDataKey;
use types::{
    AssetPolicy, AuthMode, GuardianConfig, HybridRequiredConfig, InitialAssetPolicy, InitialSigner,
    PostQuantumOnlyConfig, ProposalAction, ProposalRecord, RecoveryRecord, SignerKind,
    SignerRecord, SignerRole, SignerSignature, SpendWindowState, VaultConfig, INSTANCE_TTL_EXTEND_TO,
    INSTANCE_TTL_THRESHOLD, MAX_INITIAL_ALLOWLIST_PER_ASSET, MAX_INITIAL_POLICIES, MAX_SIGNERS,
    MIN_PROPOSAL_GRACE_LEDGERS, MIN_TIMELOCK_LEDGERS, PERSISTENT_TTL_EXTEND_TO,
    PERSISTENT_TTL_THRESHOLD,
};

#[contract]
pub struct HybridVault;

#[contractimpl]
impl HybridVault {
    #[allow(clippy::too_many_arguments)]
    pub fn __constructor(
        env: Env,
        verifier: Address,
        signers: Vec<InitialSigner>,
        auth_mode: AuthMode,
        timelock_ledgers: u32,
        proposal_grace_ledgers: u32,
        guardian_config: GuardianConfig,
        initial_policies: Vec<InitialAssetPolicy>,
    ) -> Result<(), VaultError> {
        if signers.is_empty() || signers.len() > MAX_SIGNERS {
            return Err(VaultError::TooManySigners);
        }
        if timelock_ledgers < MIN_TIMELOCK_LEDGERS {
            return Err(VaultError::InvalidTimelock);
        }
        if proposal_grace_ledgers < MIN_PROPOSAL_GRACE_LEDGERS {
            return Err(VaultError::InvalidTimelock);
        }
        if initial_policies.len() > MAX_INITIAL_POLICIES {
            return Err(VaultError::TooManyInitialPolicies);
        }

        let mut signer_ids: Vec<BytesN<32>> = Vec::new(&env);
        let mut owner_ed: u32 = 0;
        let mut owner_pq: u32 = 0;
        let mut guardian_total: u32 = 0;
        let mut guardian_pq: u32 = 0;

        for i in 0..signers.len() {
            let s = signers.get(i).unwrap();
            for j in 0..i {
                let other = signers.get(j).unwrap();
                if s.id == other.id {
                    return Err(VaultError::DuplicateSigner);
                }
            }
            let record = SignerRecord {
                id: s.id.clone(),
                kind: s.kind,
                role: s.role,
                added_ledger: env.ledger().sequence(),
            };
            let key = VaultDataKey::Signer(s.id.clone());
            env.storage().persistent().set(&key, &record);
            env.storage().persistent().extend_ttl(
                &key,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_TTL_EXTEND_TO,
            );
            signer_ids.push_back(s.id.clone());

            match s.role {
                SignerRole::Owner => match s.kind {
                    SignerKind::Ed25519 => owner_ed += 1,
                    _ => owner_pq += 1,
                },
                SignerRole::Guardian => {
                    guardian_total += 1;
                    if s.kind != SignerKind::Ed25519 {
                        guardian_pq += 1;
                    }
                }
            }
        }

        match &auth_mode {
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

        if guardian_config.enabled
            && (guardian_config.threshold < 1
                || guardian_config.delay_ledgers <= timelock_ledgers
                || guardian_total < guardian_config.threshold
                || guardian_pq < 1)
        {
            return Err(VaultError::InvalidGuardianConfig);
        }

        for i in 0..initial_policies.len() {
            let ip = initial_policies.get(i).unwrap();
            if ip.policy.limit <= 0 || ip.policy.window_ledgers < 1 {
                return Err(VaultError::InvalidPolicy);
            }
            if ip.allowlist.len() > MAX_INITIAL_ALLOWLIST_PER_ASSET {
                return Err(VaultError::TooManyInitialAllowlistEntries);
            }
            let policy_key = VaultDataKey::AssetPolicy(ip.asset.clone());
            env.storage().persistent().set(&policy_key, &ip.policy);
            env.storage().persistent().extend_ttl(
                &policy_key,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_TTL_EXTEND_TO,
            );
            for dest in ip.allowlist.iter() {
                let al_key = VaultDataKey::Allowlist(ip.asset.clone(), dest.clone());
                env.storage().persistent().set(&al_key, &true);
                env.storage().persistent().extend_ttl(
                    &al_key,
                    PERSISTENT_TTL_THRESHOLD,
                    PERSISTENT_TTL_EXTEND_TO,
                );
            }
        }

        let config = VaultConfig {
            verifier,
            auth_mode,
            timelock_ledgers,
            proposal_grace_ledgers,
            guardian_config,
            next_proposal_id: 0,
            next_recovery_id: 0,
        };

        env.storage().instance().set(&VaultDataKey::Config, &config);
        env.storage()
            .instance()
            .set(&VaultDataKey::SignerIds, &signer_ids);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        VaultInitialized {
            verifier: config.verifier.clone(),
            owner_count: owner_ed + owner_pq,
            guardian_count: guardian_total,
        }
        .publish(&env);

        Ok(())
    }

    pub fn propose_action(env: Env, action: ProposalAction) -> Result<u64, VaultError> {
        governance::propose_action(&env, action)
    }

    pub fn execute_proposal(env: Env, proposal_id: u64) -> Result<(), VaultError> {
        governance::execute_proposal(&env, proposal_id)
    }

    pub fn cancel_proposal(env: Env, proposal_id: u64) -> Result<(), VaultError> {
        governance::cancel_proposal(&env, proposal_id)
    }

    pub fn propose_recovery(
        env: Env,
        new_owners: Vec<InitialSigner>,
        new_auth_mode: AuthMode,
    ) -> Result<u64, VaultError> {
        recovery::propose_recovery(&env, new_owners, new_auth_mode)
    }

    pub fn veto_recovery(env: Env, recovery_id: u64) -> Result<(), VaultError> {
        recovery::veto_recovery(&env, recovery_id)
    }

    pub fn execute_recovery(env: Env, recovery_id: u64) -> Result<(), VaultError> {
        recovery::execute_recovery(&env, recovery_id)
    }

    pub fn get_config(env: Env) -> VaultConfig {
        env.storage().instance().get(&VaultDataKey::Config).unwrap()
    }

    pub fn get_signer(env: Env, signer_id: BytesN<32>) -> Result<SignerRecord, VaultError> {
        let key = VaultDataKey::Signer(signer_id);
        env.storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::SignerNotFound)
    }

    pub fn get_signer_ids(env: Env) -> Vec<BytesN<32>> {
        env.storage()
            .instance()
            .get(&VaultDataKey::SignerIds)
            .unwrap()
    }

    pub fn list_signers(env: Env) -> Vec<SignerRecord> {
        let ids: Vec<BytesN<32>> = env
            .storage()
            .instance()
            .get(&VaultDataKey::SignerIds)
            .unwrap();
        let mut records = Vec::new(&env);
        for id in ids.iter() {
            let key = VaultDataKey::Signer(id);
            let record: SignerRecord = env.storage().persistent().get(&key).unwrap();
            records.push_back(record);
        }
        records
    }

    pub fn get_asset_policy(env: Env, asset: Address) -> Result<AssetPolicy, VaultError> {
        let key = VaultDataKey::AssetPolicy(asset);
        env.storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::AssetNotConfigured)
    }

    pub fn get_proposal(env: Env, proposal_id: u64) -> Result<ProposalRecord, VaultError> {
        let key = VaultDataKey::Proposal(proposal_id);
        env.storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::ProposalNotFound)
    }

    pub fn get_recovery(env: Env, recovery_id: u64) -> Result<RecoveryRecord, VaultError> {
        let key = VaultDataKey::Recovery(recovery_id);
        env.storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::RecoveryNotFound)
    }

    pub fn is_allowlisted(env: Env, asset: Address, destination: Address) -> bool {
        let key = VaultDataKey::Allowlist(asset, destination);
        env.storage()
            .persistent()
            .get::<_, bool>(&key)
            .unwrap_or(false)
    }

    pub fn get_spend_usage(env: Env, asset: Address) -> SpendWindowState {
        let policy_key = VaultDataKey::AssetPolicy(asset.clone());
        let policy: Option<AssetPolicy> = env.storage().persistent().get(&policy_key);
        let policy = match policy {
            Some(p) => p,
            None => {
                return SpendWindowState {
                    window_id: 0,
                    spent: 0,
                }
            }
        };
        let current_window = (env.ledger().sequence() as u64) / (policy.window_ledgers as u64);
        let spend_key = VaultDataKey::SpendWindow(asset);
        let state: Option<SpendWindowState> = env.storage().persistent().get(&spend_key);
        match state {
            Some(s) if s.window_id == current_window => s,
            _ => SpendWindowState {
                window_id: current_window,
                spent: 0,
            },
        }
    }
}

#[contractimpl]
impl CustomAccountInterface for HybridVault {
    type Signature = Vec<SignerSignature>;
    type Error = VaultError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Vec<SignerSignature>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), VaultError> {
        auth::check_auth(&env, &signature_payload, &signatures, &auth_contexts)
    }
}

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_adversarial;
