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
