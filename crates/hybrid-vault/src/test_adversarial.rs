extern crate std;

use soroban_sdk::testutils::{Address as _, BytesN as _, Ledger};
use soroban_sdk::{vec, Address, BytesN, Env, Vec};

use crate::errors::VaultError;
use crate::types::{
    AssetPolicy, AuthMode, GuardianConfig, HybridRequiredConfig, InitialAssetPolicy, InitialSigner,
    PostQuantumOnlyConfig, ProposalAction, SignerKind, SignerRole,
};
use crate::HybridVaultClient;

#[allow(clippy::too_many_arguments)]
fn deploy_vault<'a>(
    env: &Env,
    verifier: &Address,
    signers: Vec<InitialSigner>,
    auth_mode: AuthMode,
    timelock_ledgers: u32,
    proposal_grace_ledgers: u32,
    guardian_config: GuardianConfig,
    initial_policies: Vec<InitialAssetPolicy>,
) -> HybridVaultClient<'a> {
    let vault_id = env.register(
        crate::HybridVault,
        (
            verifier,
            signers,
            auth_mode,
            timelock_ledgers,
            proposal_grace_ledgers,
            guardian_config,
            initial_policies,
        ),
    );
    HybridVaultClient::new(env, &vault_id)
}

fn make_ed25519_signer(env: &Env, role: SignerRole) -> InitialSigner {
    InitialSigner {
        id: BytesN::random(env),
        kind: SignerKind::Ed25519,
        role,
    }
}

fn make_mldsa_signer(env: &Env, role: SignerRole) -> InitialSigner {
    InitialSigner {
        id: BytesN::random(env),
        kind: SignerKind::MlDsa44,
        role,
    }
}

fn default_guardian_config() -> GuardianConfig {
    GuardianConfig {
        enabled: false,
        threshold: 0,
        delay_ledgers: 0,
    }
}

fn setup_env() -> Env {
    let env = Env::default();
    env.mock_all_auths();
    env
}

// === Lockout prevention tests ===

#[test]
fn test_cannot_remove_last_ed25519_in_hybrid_mode() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed.clone(), pq.clone()],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::RemoveSigner(ed.id.clone()));
    assert_eq!(result, Err(Ok(VaultError::LockoutPrevented)));
}

#[test]
fn test_cannot_remove_last_mldsa_in_hybrid_mode() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed.clone(), pq.clone()],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::RemoveSigner(pq.id.clone()));
    assert_eq!(result, Err(Ok(VaultError::LockoutPrevented)));
}

#[test]
fn test_cannot_switch_to_pq_only_without_enough_pq_signers() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::UpdateAuthMode(
        AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa: 3 }),
    ));
    assert_eq!(result, Err(Ok(VaultError::LockoutPrevented)));
}

// === Double-execution prevention ===

#[test]
fn test_cannot_execute_proposal_twice() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_signer = make_ed25519_signer(&env, SignerRole::Owner);
    let proposal_id = client.propose_action(&ProposalAction::AddSigner(new_signer));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    let result = client.try_execute_proposal(&proposal_id);
    assert_eq!(result, Err(Ok(VaultError::ProposalNotPending)));
}

#[test]
fn test_cannot_execute_cancelled_proposal() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_signer = make_ed25519_signer(&env, SignerRole::Owner);
    let proposal_id = client.propose_action(&ProposalAction::AddSigner(new_signer));

    client.cancel_proposal(&proposal_id);

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    let result = client.try_execute_proposal(&proposal_id);
    assert_eq!(result, Err(Ok(VaultError::ProposalNotPending)));
}

// === Recovery adversarial tests ===

#[test]
fn test_cannot_execute_vetoed_recovery() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);
    let guardian = make_mldsa_signer(&env, SignerRole::Guardian);

    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq, guardian],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        gc,
        Vec::new(&env),
    );

    let new_ed = make_ed25519_signer(&env, SignerRole::Owner);
    let new_pq = make_mldsa_signer(&env, SignerRole::Owner);
    let new_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let recovery_id = client.propose_recovery(&vec![&env, new_ed, new_pq], &new_mode);
    client.veto_recovery(&recovery_id);

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 201);
    let result = client.try_execute_recovery(&recovery_id);
    assert_eq!(result, Err(Ok(VaultError::ProposalNotPending)));
}

#[test]
fn test_recovery_before_delay_fails() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);
    let guardian = make_mldsa_signer(&env, SignerRole::Guardian);

    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq, guardian],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        gc,
        Vec::new(&env),
    );

    let new_ed = make_ed25519_signer(&env, SignerRole::Owner);
    let new_pq = make_mldsa_signer(&env, SignerRole::Owner);
    let new_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let recovery_id = client.propose_recovery(&vec![&env, new_ed, new_pq], &new_mode);

    let result = client.try_execute_recovery(&recovery_id);
    assert_eq!(result, Err(Ok(VaultError::TimelockNotElapsed)));
}

// === Guardian config adversarial tests ===

#[test]
#[should_panic]
fn test_cannot_create_guardian_with_ed25519_only() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);
    let ed_guardian = make_ed25519_signer(&env, SignerRole::Guardian);

    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq, ed_guardian],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        gc,
        Vec::new(&env),
    );
}

// === Invalid policy tests ===

#[test]
fn test_propose_invalid_policy_zero_limit() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let asset = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 0,
        window_ledgers: 100,
        allowlist_enabled: false,
    };

    let result = client.try_propose_action(&ProposalAction::SetAssetPolicy(asset, policy));
    assert_eq!(result, Err(Ok(VaultError::InvalidPolicy)));
}

#[test]
fn test_propose_invalid_timelock_too_short() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::UpdateTimelockConfig(0, 20));
    assert_eq!(result, Err(Ok(VaultError::InvalidTimelock)));
}

#[test]
fn test_propose_invalid_grace_too_short() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::UpdateTimelockConfig(10, 5));
    assert_eq!(result, Err(Ok(VaultError::InvalidTimelock)));
}

// === Duplicate signer proposal tests ===

#[test]
fn test_propose_add_duplicate_signer() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed.clone(), pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::AddSigner(ed.clone()));
    assert_eq!(result, Err(Ok(VaultError::DuplicateSigner)));
}

// === Non-existent proposal/recovery tests ===

#[test]
fn test_execute_nonexistent_proposal() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_execute_proposal(&999);
    assert_eq!(result, Err(Ok(VaultError::ProposalNotFound)));
}

#[test]
fn test_execute_nonexistent_recovery() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let client = deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 1,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_execute_recovery(&999);
    assert_eq!(result, Err(Ok(VaultError::RecoveryNotFound)));
}

// === Max signers test ===

#[test]
#[should_panic]
fn test_too_many_signers_at_construction() {
    let env = setup_env();
    let verifier = Address::generate(&env);

    let mut signers: Vec<InitialSigner> = Vec::new(&env);
    for _ in 0..17 {
        signers.push_back(make_ed25519_signer(&env, SignerRole::Owner));
    }

    deploy_vault(
        &env,
        &verifier,
        signers,
        AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa: 1 }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );
}

// === Auth mode threshold validation ===

#[test]
#[should_panic]
fn test_hybrid_zero_ed25519_threshold() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    deploy_vault(
        &env,
        &verifier,
        vec![&env, ed, pq],
        AuthMode::HybridRequired(HybridRequiredConfig {
            min_ed25519: 0,
            min_mldsa: 1,
        }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );
}

#[test]
#[should_panic]
fn test_pq_only_zero_threshold() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    deploy_vault(
        &env,
        &verifier,
        vec![&env, pq],
        AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa: 0 }),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );
}

// ==========================================================================
// Real __check_auth adversarial tests (no mock_all_auths)
// ==========================================================================

use ed25519_dalek::{Signer as DalekSigner, SigningKey as Ed25519SigningKey};
use ml_dsa::{Generate, MlDsa44, MlDsa65, SigningKey as MlDsaSigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::token::StellarAssetClient;
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{IntoVal, Symbol};

use crate::types::{SignerSignature, VaultMlDsaSigData};

const VERIFIER_CONTEXT: &[u8] = b"latticekeep-mldsa-v1";

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

struct Ed25519Signer {
    signing_key: Ed25519SigningKey,
    signer_id: [u8; 32],
}

impl Ed25519Signer {
    fn generate() -> Self {
        let signing_key = Ed25519SigningKey::generate(&mut rand_core::OsRng);
        let signer_id = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            signer_id,
        }
    }

    fn initial_signer(&self, env: &Env, role: SignerRole) -> InitialSigner {
        InitialSigner {
            id: BytesN::from_array(env, &self.signer_id),
            kind: SignerKind::Ed25519,
            role,
        }
    }

    fn make_signature(&self, env: &Env, payload: &[u8; 32]) -> SignerSignature {
        let sig_bytes = self.signing_key.sign(payload).to_bytes();
        SignerSignature {
            signer_id: BytesN::from_array(env, &self.signer_id),
            sig_data: soroban_sdk::Bytes::from_slice(env, &sig_bytes),
        }
    }
}

struct MlDsa44Signer {
    sk: MlDsaSigningKey<MlDsa44>,
    pk_bytes: std::vec::Vec<u8>,
    pk_hash: [u8; 32],
}

impl MlDsa44Signer {
    fn generate() -> Self {
        let sk = MlDsaSigningKey::<MlDsa44>::generate();
        let vk: &ml_dsa::VerifyingKey<MlDsa44> = sk.as_ref();
        let encoded = vk.encode();
        let pk_bytes: std::vec::Vec<u8> = AsRef::<[u8]>::as_ref(&encoded).to_vec();
        let pk_hash = sha256_hash(&pk_bytes);
        Self {
            sk,
            pk_bytes,
            pk_hash,
        }
    }

    fn initial_signer(&self, env: &Env, role: SignerRole) -> InitialSigner {
        InitialSigner {
            id: BytesN::from_array(env, &self.pk_hash),
            kind: SignerKind::MlDsa44,
            role,
        }
    }

    fn make_signature(&self, env: &Env, payload: &[u8; 32]) -> SignerSignature {
        let expanded = self.sk.expanded_key();
        let sig = expanded
            .sign_deterministic(payload, VERIFIER_CONTEXT)
            .expect("signing failed");
        let encoded_sig = sig.encode();
        let sig_bytes: std::vec::Vec<u8> = AsRef::<[u8]>::as_ref(&encoded_sig).to_vec();

        let sig_data = VaultMlDsaSigData {
            public_key: soroban_sdk::Bytes::from_slice(env, &self.pk_bytes),
            signature: soroban_sdk::Bytes::from_slice(env, &sig_bytes),
        };
        SignerSignature {
            signer_id: BytesN::from_array(env, &self.pk_hash),
            sig_data: sig_data.to_xdr(env),
        }
    }

    fn make_tampered_signature(&self, env: &Env, payload: &[u8; 32]) -> SignerSignature {
        let expanded = self.sk.expanded_key();
        let sig = expanded
            .sign_deterministic(payload, VERIFIER_CONTEXT)
            .expect("signing failed");
        let encoded_sig = sig.encode();
        let mut sig_bytes: std::vec::Vec<u8> = AsRef::<[u8]>::as_ref(&encoded_sig).to_vec();
        sig_bytes[0] ^= 0xFF;

        let sig_data = VaultMlDsaSigData {
            public_key: soroban_sdk::Bytes::from_slice(env, &self.pk_bytes),
            signature: soroban_sdk::Bytes::from_slice(env, &sig_bytes),
        };
        SignerSignature {
            signer_id: BytesN::from_array(env, &self.pk_hash),
            sig_data: sig_data.to_xdr(env),
        }
    }
}

struct MlDsa65Signer {
    sk: MlDsaSigningKey<MlDsa65>,
    pk_bytes: std::vec::Vec<u8>,
    pk_hash: [u8; 32],
}

impl MlDsa65Signer {
    fn generate() -> Self {
        let sk = MlDsaSigningKey::<MlDsa65>::generate();
        let vk: &ml_dsa::VerifyingKey<MlDsa65> = sk.as_ref();
        let encoded = vk.encode();
        let pk_bytes: std::vec::Vec<u8> = AsRef::<[u8]>::as_ref(&encoded).to_vec();
        let pk_hash = sha256_hash(&pk_bytes);
        Self {
            sk,
            pk_bytes,
            pk_hash,
        }
    }

    fn initial_signer(&self, env: &Env, role: SignerRole) -> InitialSigner {
        InitialSigner {
            id: BytesN::from_array(env, &self.pk_hash),
            kind: SignerKind::MlDsa65,
            role,
        }
    }

    fn make_signature(&self, env: &Env, payload: &[u8; 32]) -> SignerSignature {
        let expanded = self.sk.expanded_key();
        let sig = expanded
            .sign_deterministic(payload, VERIFIER_CONTEXT)
            .expect("signing failed");
        let encoded_sig = sig.encode();
        let sig_bytes: std::vec::Vec<u8> = AsRef::<[u8]>::as_ref(&encoded_sig).to_vec();

        let sig_data = VaultMlDsaSigData {
            public_key: soroban_sdk::Bytes::from_slice(env, &self.pk_bytes),
            signature: soroban_sdk::Bytes::from_slice(env, &sig_bytes),
        };
        SignerSignature {
            signer_id: BytesN::from_array(env, &self.pk_hash),
            sig_data: sig_data.to_xdr(env),
        }
    }

    fn make_sig_data_as_kind44(&self, env: &Env, payload: &[u8; 32]) -> SignerSignature {
        let expanded = self.sk.expanded_key();
        let sig = expanded
            .sign_deterministic(payload, VERIFIER_CONTEXT)
            .expect("signing failed");
        let encoded_sig = sig.encode();
        let sig_bytes: std::vec::Vec<u8> = AsRef::<[u8]>::as_ref(&encoded_sig).to_vec();

        let sig_data = VaultMlDsaSigData {
            public_key: soroban_sdk::Bytes::from_slice(env, &self.pk_bytes),
            signature: soroban_sdk::Bytes::from_slice(env, &sig_bytes),
        };
        SignerSignature {
            signer_id: BytesN::from_array(env, &self.pk_hash),
            sig_data: sig_data.to_xdr(env),
        }
    }
}

fn register_verifier(env: &Env) -> Address {
    let context_bytes = soroban_sdk::Bytes::from_slice(env, VERIFIER_CONTEXT);
    env.register(mldsa_verifier::MlDsaVerifier, (context_bytes,))
}

fn sort_signatures(sigs: &mut [SignerSignature]) {
    sigs.sort_by_key(|a| a.signer_id.to_array());
}

fn make_transfer_context(
    env: &Env,
    token_addr: &Address,
    vault_addr: &Address,
    to: &Address,
    amount: i128,
) -> Context {
    Context::Contract(ContractContext {
        contract: token_addr.clone(),
        fn_name: Symbol::new(env, "transfer"),
        args: vec![
            env,
            vault_addr.clone().into_val(env),
            to.clone().into_val(env),
            amount.into_val(env),
        ],
    })
}

fn make_self_call_context(env: &Env, vault_addr: &Address, fn_name: &str) -> Context {
    Context::Contract(ContractContext {
        contract: vault_addr.clone(),
        fn_name: Symbol::new(env, fn_name),
        args: Vec::new(env),
    })
}

#[allow(clippy::too_many_arguments)]
fn deploy_vault_no_mock<'a>(
    env: &Env,
    verifier: &Address,
    signers: Vec<InitialSigner>,
    auth_mode: AuthMode,
    timelock_ledgers: u32,
    proposal_grace_ledgers: u32,
    guardian_config: GuardianConfig,
    initial_policies: Vec<InitialAssetPolicy>,
) -> (Address, HybridVaultClient<'a>) {
    let vault_id = env.register(
        crate::HybridVault,
        (
            verifier,
            signers,
            auth_mode,
            timelock_ledgers,
            proposal_grace_ledgers,
            guardian_config,
            initial_policies,
        ),
    );
    let client = HybridVaultClient::new(env, &vault_id);
    (vault_id, client)
}

fn setup_hybrid_vault_with_token(
    env: &Env,
) -> (Address, Address, Address, Ed25519Signer, MlDsa65Signer) {
    let verifier_addr = register_verifier(env);
    let ed = Ed25519Signer::generate();
    let pq = MlDsa65Signer::generate();

    let token_admin = Address::generate(env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_addr = sac.address();
    let recipient = Address::generate(env);

    let policy = AssetPolicy {
        limit: 10_000,
        window_ledgers: 100,
        allowlist_enabled: true,
    };
    let initial_policy = InitialAssetPolicy {
        asset: token_addr.clone(),
        policy,
        allowlist: vec![env, recipient.clone()],
    };

    let signers = vec![
        env,
        ed.initial_signer(env, SignerRole::Owner),
        pq.initial_signer(env, SignerRole::Owner),
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _) = deploy_vault_no_mock(
        env,
        &verifier_addr,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![env, initial_policy],
    );

    let sac_admin = StellarAssetClient::new(env, &token_addr);
    env.mock_all_auths();
    sac_admin.mint(&vault_addr, &100_000);
    env.set_auths(&[]);

    (vault_addr, token_addr, recipient, ed, pq)
}

// === Test 7: Ed25519-only rejected in hybrid mode ===

#[test]
fn test_check_auth_ed25519_only_rejected_in_hybrid_mode() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, _pq) = setup_hybrid_vault_with_token(&env);

    let payload = [10u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![ed.make_signature(&env, &payload)];
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::InsufficientMlDsaThreshold)));
}

// === Test 8: ML-DSA-only rejected in hybrid mode ===

#[test]
fn test_check_auth_mldsa_only_rejected_in_hybrid_mode() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, _ed, pq) = setup_hybrid_vault_with_token(&env);

    let payload = [11u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![pq.make_signature(&env, &payload)];
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::InsufficientEd25519Threshold)));
}

// === Test 9: Tampered ML-DSA sig rejected ===

#[test]
fn test_check_auth_tampered_mldsa_sig_rejected() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed = Ed25519Signer::generate();
    let pq = MlDsa44Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_addr = sac.address();
    let recipient = Address::generate(&env);

    let policy = AssetPolicy {
        limit: 10_000,
        window_ledgers: 100,
        allowlist_enabled: true,
    };
    let initial_policy = InitialAssetPolicy {
        asset: token_addr.clone(),
        policy,
        allowlist: vec![&env, recipient.clone()],
    };

    let signers = vec![
        &env,
        ed.initial_signer(&env, SignerRole::Owner),
        pq.initial_signer(&env, SignerRole::Owner),
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _) = deploy_vault_no_mock(
        &env,
        &verifier_addr,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    let sac_admin = StellarAssetClient::new(&env, &token_addr);
    env.mock_all_auths();
    sac_admin.mint(&vault_addr, &50_000);
    env.set_auths(&[]);

    let payload = [12u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_tampered_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert!(result.is_err());
}

// === Test 10: ML-DSA kind mismatch rejected ===

#[test]
fn test_check_auth_mldsa_kind_mismatch_rejected() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed = Ed25519Signer::generate();
    let pq65 = MlDsa65Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_addr = sac.address();
    let recipient = Address::generate(&env);

    let policy = AssetPolicy {
        limit: 10_000,
        window_ledgers: 100,
        allowlist_enabled: true,
    };
    let initial_policy = InitialAssetPolicy {
        asset: token_addr.clone(),
        policy,
        allowlist: vec![&env, recipient.clone()],
    };

    let signer_as_44 = InitialSigner {
        id: BytesN::from_array(&env, &pq65.pk_hash),
        kind: SignerKind::MlDsa44,
        role: SignerRole::Owner,
    };

    let signers = vec![
        &env,
        ed.initial_signer(&env, SignerRole::Owner),
        signer_as_44,
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _) = deploy_vault_no_mock(
        &env,
        &verifier_addr,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    let sac_admin = StellarAssetClient::new(&env, &token_addr);
    env.mock_all_auths();
    sac_admin.mint(&vault_addr, &50_000);
    env.set_auths(&[]);

    let payload = [13u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq65.make_sig_data_as_kind44(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::MlDsaKindMismatch)));
}

// === Test 11: Duplicate signer rejected ===

#[test]
fn test_check_auth_duplicate_signer_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, _pq) = setup_hybrid_vault_with_token(&env);

    let payload = [14u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sig1 = ed.make_signature(&env, &payload);
    let sig2 = ed.make_signature(&env, &payload);
    let sigs = vec![&env, sig1, sig2];

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sigs.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::DuplicateOrUnsortedSigner)));
}

// === Test 12: Unsorted signers rejected ===

#[test]
fn test_check_auth_unsorted_signers_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    let payload = [15u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    sigs.reverse();
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::DuplicateOrUnsortedSigner)));
}

// === Test 13: Unknown signer rejected ===

#[test]
fn test_check_auth_unknown_signer_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, _ed, _pq) = setup_hybrid_vault_with_token(&env);

    let unknown_ed = Ed25519Signer::generate();
    let payload = [16u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![unknown_ed.make_signature(&env, &payload)];
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::UnknownSigner)));
}

// === Test 14: Guardian cannot authorize spend ===

#[test]
fn test_check_auth_guardian_cannot_authorize_spend() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed_owner = Ed25519Signer::generate();
    let pq_owner = MlDsa65Signer::generate();
    let pq_guardian = MlDsa44Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_addr = sac.address();
    let recipient = Address::generate(&env);

    let policy = AssetPolicy {
        limit: 10_000,
        window_ledgers: 100,
        allowlist_enabled: true,
    };
    let initial_policy = InitialAssetPolicy {
        asset: token_addr.clone(),
        policy,
        allowlist: vec![&env, recipient.clone()],
    };

    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    let signers = vec![
        &env,
        ed_owner.initial_signer(&env, SignerRole::Owner),
        pq_owner.initial_signer(&env, SignerRole::Owner),
        pq_guardian.initial_signer(&env, SignerRole::Guardian),
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _) = deploy_vault_no_mock(
        &env,
        &verifier_addr,
        signers,
        auth_mode,
        10,
        20,
        gc,
        vec![&env, initial_policy],
    );

    let sac_admin = StellarAssetClient::new(&env, &token_addr);
    env.mock_all_auths();
    sac_admin.mint(&vault_addr, &50_000);
    env.set_auths(&[]);

    let payload = [17u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![pq_guardian.make_signature(&env, &payload)];
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::RoleMismatch)));
}

// === Test 15: Ed25519-only guardian recovery rejected ===

#[test]
fn test_check_auth_ed25519_only_guardian_recovery_rejected() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed_owner = Ed25519Signer::generate();
    let pq_owner = MlDsa65Signer::generate();
    let pq_guardian = MlDsa44Signer::generate();
    let ed_guardian = Ed25519Signer::generate();

    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    let signers = vec![
        &env,
        ed_owner.initial_signer(&env, SignerRole::Owner),
        pq_owner.initial_signer(&env, SignerRole::Owner),
        pq_guardian.initial_signer(&env, SignerRole::Guardian),
        ed_guardian.initial_signer(&env, SignerRole::Guardian),
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _) = deploy_vault_no_mock(
        &env,
        &verifier_addr,
        signers,
        auth_mode,
        10,
        20,
        gc,
        Vec::new(&env),
    );

    let payload = [18u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![ed_guardian.make_signature(&env, &payload)];
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_self_call_context(&env, &vault_addr, "propose_recovery"),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::MissingMlDsaGuardian)));
}

// === Test 16: Approve context rejected ===

#[test]
fn test_check_auth_approve_bypass_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    let payload = [19u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        Context::Contract(ContractContext {
            contract: token_addr.clone(),
            fn_name: Symbol::new(&env, "approve"),
            args: vec![
                &env,
                vault_addr.clone().into_val(&env),
                recipient.clone().into_val(&env),
                1000_i128.into_val(&env),
                200_u32.into_val(&env),
            ],
        }),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::UnauthorizedContext)));
}

// === Test 17: transfer_from and burn rejected ===

#[test]
fn test_check_auth_transfer_from_and_burn_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    let payload = [20u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);

    for fn_name in &["transfer_from", "burn"] {
        let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);
        let contexts = vec![
            &env,
            Context::Contract(ContractContext {
                contract: token_addr.clone(),
                fn_name: Symbol::new(&env, fn_name),
                args: vec![
                    &env,
                    vault_addr.clone().into_val(&env),
                    recipient.clone().into_val(&env),
                    100_i128.into_val(&env),
                ],
            }),
        ];

        let result = env.try_invoke_contract_check_auth::<VaultError>(
            &vault_addr,
            &payload_bn,
            sig_vec.into_val(&env),
            &contexts,
        );
        assert_eq!(
            result,
            Err(Ok(VaultError::UnauthorizedContext)),
            "should reject {fn_name}"
        );
    }
}

// === Test 18: Mixed governance and spend rejected ===

#[test]
fn test_check_auth_mixed_governance_and_spend_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    let payload = [21u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_self_call_context(&env, &vault_addr, "propose_action"),
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::MixedContextTier)));
}

// === Test 19: Unconfigured asset rejected ===

#[test]
fn test_check_auth_unconfigured_asset_rejected() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed = Ed25519Signer::generate();
    let pq = MlDsa65Signer::generate();

    let signers = vec![
        &env,
        ed.initial_signer(&env, SignerRole::Owner),
        pq.initial_signer(&env, SignerRole::Owner),
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _) = deploy_vault_no_mock(
        &env,
        &verifier_addr,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let unknown_token = Address::generate(&env);
    let recipient = Address::generate(&env);

    let payload = [22u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &unknown_token, &vault_addr, &recipient, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::AssetNotConfigured)));
}

// === Test 20: Non-allowlisted destination rejected ===

#[test]
fn test_check_auth_non_allowlisted_destination_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, _recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    let non_allowed = Address::generate(&env);

    let payload = [23u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &non_allowed, 100),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::DestinationNotAllowlisted)));
}

// === Test 21: Zero and negative amount rejected ===

#[test]
fn test_check_auth_zero_and_negative_amount_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    for amount in [0_i128, -100_i128] {
        let payload = [24u8; 32];
        let payload_bn = BytesN::from_array(&env, &payload);

        let mut sigs = std::vec![
            ed.make_signature(&env, &payload),
            pq.make_signature(&env, &payload),
        ];
        sort_signatures(&mut sigs);
        let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

        let contexts = vec![
            &env,
            make_transfer_context(&env, &token_addr, &vault_addr, &recipient, amount),
        ];

        let result = env.try_invoke_contract_check_auth::<VaultError>(
            &vault_addr,
            &payload_bn,
            sig_vec.into_val(&env),
            &contexts,
        );
        assert_eq!(
            result,
            Err(Ok(VaultError::InvalidTransferAmount)),
            "should reject amount {amount}"
        );
    }
}

// === Test 22: Spend exceeding limit rejected ===

#[test]
fn test_check_auth_spend_exceeding_limit_rejected() {
    let env = Env::default();
    let (vault_addr, token_addr, recipient, ed, pq) = setup_hybrid_vault_with_token(&env);

    let payload = [25u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 10_001),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Err(Ok(VaultError::SpendingLimitExceeded)));
}
