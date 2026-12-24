extern crate std;

use soroban_sdk::testutils::{Address as _, BytesN as _, Ledger};
use soroban_sdk::{vec, Address, BytesN, Env, Vec};

use crate::errors::VaultError;
use crate::storage::VaultDataKey;
use crate::types::{
    AssetPolicy, AuthMode, GuardianConfig, HybridRequiredConfig, InitialAssetPolicy, InitialSigner,
    PostQuantumOnlyConfig, ProposalAction, ProposalStatus, SignerKind, SignerRole,
    SpendWindowState,
};
use crate::HybridVaultClient;

fn setup_env() -> Env {
    let env = Env::default();
    env.mock_all_auths();
    env
}

fn random_signer_id(env: &Env) -> BytesN<32> {
    BytesN::random(env)
}

fn default_guardian_config() -> GuardianConfig {
    GuardianConfig {
        enabled: false,
        threshold: 0,
        delay_ledgers: 0,
    }
}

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
        id: random_signer_id(env),
        kind: SignerKind::Ed25519,
        role,
    }
}

fn make_mldsa_signer(env: &Env, role: SignerRole) -> InitialSigner {
    InitialSigner {
        id: random_signer_id(env),
        kind: SignerKind::MlDsa44,
        role,
    }
}

// === Constructor tests ===

#[test]
fn test_constructor_basic() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner.clone(), pq_owner.clone()];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode.clone(),
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let config = client.get_config();
    assert_eq!(config.verifier, verifier);
    assert_eq!(config.auth_mode, auth_mode);
    assert_eq!(config.timelock_ledgers, 10);
    assert_eq!(config.proposal_grace_ledgers, 20);

    let ids = client.get_signer_ids();
    assert_eq!(ids.len(), 2);
}

#[test]
fn test_constructor_post_quantum_only() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let pq1 = make_mldsa_signer(&env, SignerRole::Owner);
    let pq2 = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, pq1, pq2];
    let auth_mode = AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa: 2 });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        1,
        10,
        default_guardian_config(),
        Vec::new(&env),
    );

    let ids = client.get_signer_ids();
    assert_eq!(ids.len(), 2);
}

#[test]
#[should_panic]
fn test_constructor_empty_signers() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    deploy_vault(
        &env,
        &verifier,
        Vec::new(&env),
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );
}

#[test]
#[should_panic]
fn test_constructor_duplicate_signer() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);
    let dup = ed.clone();
    let pq = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed, dup, pq];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );
}

#[test]
#[should_panic]
fn test_constructor_lockout_hybrid() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed = make_ed25519_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );
}

#[test]
fn test_constructor_with_guardian() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);
    let pq_guardian = make_mldsa_signer(&env, SignerRole::Guardian);

    let signers = vec![&env, ed_owner, pq_owner, pq_guardian];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });
    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 100,
    };

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        gc.clone(),
        Vec::new(&env),
    );

    let config = client.get_config();
    assert!(config.guardian_config.enabled);
    assert_eq!(config.guardian_config.threshold, 1);
    assert_eq!(config.guardian_config.delay_ledgers, 100);
}

#[test]
#[should_panic]
fn test_constructor_guardian_delay_too_short() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);
    let pq_guardian = make_mldsa_signer(&env, SignerRole::Guardian);

    let signers = vec![&env, ed_owner, pq_owner, pq_guardian];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });
    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 10,
    };

    deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        gc,
        Vec::new(&env),
    );
}

#[test]
fn test_constructor_with_initial_policy() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let asset = Address::generate(&env);
    let dest = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 1000,
        window_ledgers: 100,
        allowlist_enabled: true,
    };
    let initial_policy = InitialAssetPolicy {
        asset: asset.clone(),
        policy: policy.clone(),
        allowlist: vec![&env, dest.clone()],
    };

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    let stored_policy = client.get_asset_policy(&asset);
    assert_eq!(stored_policy.limit, 1000);
    assert_eq!(stored_policy.window_ledgers, 100);
    assert!(stored_policy.allowlist_enabled);
    assert!(client.is_allowlisted(&asset, &dest));
}

// === Governance tests ===

#[test]
fn test_propose_and_execute_add_signer() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner.clone(), pq_owner.clone()];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_signer = make_ed25519_signer(&env, SignerRole::Owner);
    let proposal_id = client.propose_action(&ProposalAction::AddSigner(new_signer.clone()));

    let proposal = client.get_proposal(&proposal_id);
    assert_eq!(proposal.status, ProposalStatus::Pending);

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    let proposal = client.get_proposal(&proposal_id);
    assert_eq!(proposal.status, ProposalStatus::Executed);

    let ids = client.get_signer_ids();
    assert_eq!(ids.len(), 3);
}

#[test]
fn test_propose_and_cancel() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner.clone(), pq_owner.clone()];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_signer = make_ed25519_signer(&env, SignerRole::Owner);
    let proposal_id = client.propose_action(&ProposalAction::AddSigner(new_signer));

    client.cancel_proposal(&proposal_id);

    let proposal = client.get_proposal(&proposal_id);
    assert_eq!(proposal.status, ProposalStatus::Cancelled);
}

#[test]
fn test_proposal_timelock_not_elapsed() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        100,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_signer = make_ed25519_signer(&env, SignerRole::Owner);
    let proposal_id = client.propose_action(&ProposalAction::AddSigner(new_signer));

    let result = client.try_execute_proposal(&proposal_id);
    assert_eq!(result, Err(Ok(VaultError::TimelockNotElapsed)));
}

#[test]
fn test_proposal_expired() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_signer = make_ed25519_signer(&env, SignerRole::Owner);
    let proposal_id = client.propose_action(&ProposalAction::AddSigner(new_signer));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 100);
    let result = client.try_execute_proposal(&proposal_id);
    assert_eq!(result, Err(Ok(VaultError::ProposalExpired)));
}

#[test]
fn test_propose_update_auth_mode() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);
    let pq_owner2 = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner, pq_owner2];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_mode = AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa: 2 });
    let proposal_id = client.propose_action(&ProposalAction::UpdateAuthMode(new_mode.clone()));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    let config = client.get_config();
    assert_eq!(config.auth_mode, new_mode);
}

#[test]
fn test_propose_set_asset_policy() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let asset = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 5000,
        window_ledgers: 50,
        allowlist_enabled: false,
    };

    let proposal_id = client.propose_action(&ProposalAction::SetAssetPolicy(
        asset.clone(),
        policy.clone(),
    ));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    let stored = client.get_asset_policy(&asset);
    assert_eq!(stored.limit, 5000);
    assert_eq!(stored.window_ledgers, 50);
}

#[test]
fn test_propose_remove_signer_lockout_prevented() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner.clone(), pq_owner.clone()];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let result = client.try_propose_action(&ProposalAction::RemoveSigner(ed_owner.id.clone()));
    assert_eq!(result, Err(Ok(VaultError::LockoutPrevented)));
}

// === Read-only view tests ===

#[test]
fn test_get_signer() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner.clone(), pq_owner.clone()];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let record = client.get_signer(&ed_owner.id);
    assert_eq!(record.kind, SignerKind::Ed25519);
    assert_eq!(record.role, SignerRole::Owner);
}

#[test]
fn test_get_signer_not_found() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let fake_id = random_signer_id(&env);
    let result = client.try_get_signer(&fake_id);
    assert_eq!(result, Err(Ok(VaultError::SignerNotFound)));
}

// === Recovery tests ===

#[test]
fn test_propose_and_execute_recovery() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);
    let pq_guardian = make_mldsa_signer(&env, SignerRole::Guardian);

    let signers = vec![&env, ed_owner, pq_owner, pq_guardian];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });
    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        gc,
        Vec::new(&env),
    );

    let new_ed = make_ed25519_signer(&env, SignerRole::Owner);
    let new_pq = make_mldsa_signer(&env, SignerRole::Owner);
    let new_owners = vec![&env, new_ed.clone(), new_pq.clone()];
    let new_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let recovery_id = client.propose_recovery(&new_owners, &new_mode);

    let record = client.get_recovery(&recovery_id);
    assert_eq!(record.status, ProposalStatus::Pending);

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 201);
    client.execute_recovery(&recovery_id);

    let record = client.get_recovery(&recovery_id);
    assert_eq!(record.status, ProposalStatus::Executed);

    let ids = client.get_signer_ids();
    let mut found_new = false;
    for id in ids.iter() {
        if id == new_ed.id || id == new_pq.id {
            found_new = true;
        }
    }
    assert!(found_new);
}

#[test]
fn test_veto_recovery() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);
    let pq_guardian = make_mldsa_signer(&env, SignerRole::Guardian);

    let signers = vec![&env, ed_owner, pq_owner, pq_guardian];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });
    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        gc,
        Vec::new(&env),
    );

    let new_ed = make_ed25519_signer(&env, SignerRole::Owner);
    let new_pq = make_mldsa_signer(&env, SignerRole::Owner);
    let new_owners = vec![&env, new_ed, new_pq];
    let new_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let recovery_id = client.propose_recovery(&new_owners, &new_mode);
    client.veto_recovery(&recovery_id);

    let record = client.get_recovery(&recovery_id);
    assert_eq!(record.status, ProposalStatus::Cancelled);
}

#[test]
fn test_recovery_disabled() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let new_ed = make_ed25519_signer(&env, SignerRole::Owner);
    let new_pq = make_mldsa_signer(&env, SignerRole::Owner);
    let new_owners = vec![&env, new_ed, new_pq];
    let new_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let result = client.try_propose_recovery(&new_owners, &new_mode);
    assert_eq!(result, Err(Ok(VaultError::RecoveryDisabled)));
}

// === Allowlist tests ===

#[test]
fn test_set_allowlist_via_governance() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let asset = Address::generate(&env);
    let dest = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 5000,
        window_ledgers: 50,
        allowlist_enabled: true,
    };

    let initial_policy = InitialAssetPolicy {
        asset: asset.clone(),
        policy,
        allowlist: Vec::new(&env),
    };

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    assert!(!client.is_allowlisted(&asset, &dest));

    let proposal_id = client.propose_action(&ProposalAction::SetAllowlist(
        asset.clone(),
        dest.clone(),
        true,
    ));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    assert!(client.is_allowlisted(&asset, &dest));
}

// === Remove asset policy via governance ===

#[test]
fn test_remove_asset_policy() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let asset = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 1000,
        window_ledgers: 100,
        allowlist_enabled: false,
    };
    let initial_policy = InitialAssetPolicy {
        asset: asset.clone(),
        policy,
        allowlist: Vec::new(&env),
    };

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    let proposal_id = client.propose_action(&ProposalAction::RemoveAssetPolicy(asset.clone()));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    let result = client.try_get_asset_policy(&asset);
    assert_eq!(result, Err(Ok(VaultError::AssetNotConfigured)));
}

// === Timelock config update ===

#[test]
fn test_update_timelock_config() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let proposal_id = client.propose_action(&ProposalAction::UpdateTimelockConfig(50, 100));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    let config = client.get_config();
    assert_eq!(config.timelock_ledgers, 50);
    assert_eq!(config.proposal_grace_ledgers, 100);
}

// === list_signers tests ===

#[test]
fn test_list_signers_returns_all_records() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner.clone(), pq_owner.clone()];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let records = client.list_signers();
    assert_eq!(records.len(), 2);

    let r0 = records.get(0).unwrap();
    assert_eq!(r0.id, ed_owner.id);
    assert_eq!(r0.kind, SignerKind::Ed25519);
    assert_eq!(r0.role, SignerRole::Owner);

    let r1 = records.get(1).unwrap();
    assert_eq!(r1.id, pq_owner.id);
    assert_eq!(r1.kind, SignerKind::MlDsa44);
    assert_eq!(r1.role, SignerRole::Owner);
}

// === is_allowlisted tests ===

#[test]
fn test_is_allowlisted_returns_false_for_unknown() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let asset = Address::generate(&env);
    let dest = Address::generate(&env);
    assert!(!client.is_allowlisted(&asset, &dest));
}

// === get_spend_usage tests ===

#[test]
fn test_get_spend_usage_no_policy_returns_zero() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        Vec::new(&env),
    );

    let asset = Address::generate(&env);
    let usage = client.get_spend_usage(&asset);
    assert_eq!(usage.window_id, 0);
    assert_eq!(usage.spent, 0);
}

#[test]
fn test_get_spend_usage_with_policy_no_spend() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let asset = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 1000,
        window_ledgers: 100,
        allowlist_enabled: false,
    };
    let initial_policy = InitialAssetPolicy {
        asset: asset.clone(),
        policy,
        allowlist: Vec::new(&env),
    };

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    env.ledger().set_sequence_number(150);

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    let usage = client.get_spend_usage(&asset);
    assert_eq!(usage.window_id, 1);
    assert_eq!(usage.spent, 0);
}

#[test]
fn test_get_spend_usage_window_rollover_resets_spent() {
    let env = setup_env();
    let verifier = Address::generate(&env);
    let ed_owner = make_ed25519_signer(&env, SignerRole::Owner);
    let pq_owner = make_mldsa_signer(&env, SignerRole::Owner);

    let asset = Address::generate(&env);
    let policy = AssetPolicy {
        limit: 1000,
        window_ledgers: 100,
        allowlist_enabled: false,
    };
    let initial_policy = InitialAssetPolicy {
        asset: asset.clone(),
        policy,
        allowlist: Vec::new(&env),
    };

    let signers = vec![&env, ed_owner, pq_owner];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    env.ledger().set_sequence_number(50);

    let client = deploy_vault(
        &env,
        &verifier,
        signers,
        auth_mode,
        10,
        20,
        default_guardian_config(),
        vec![&env, initial_policy],
    );

    let vault_addr = client.address.clone();
    let spend_key = VaultDataKey::SpendWindow(asset.clone());
    env.as_contract(&vault_addr, || {
        env.storage().persistent().set(
            &spend_key,
            &SpendWindowState {
                window_id: 0,
                spent: 500,
            },
        );
    });

    let usage = client.get_spend_usage(&asset);
    assert_eq!(usage.window_id, 0);
    assert_eq!(usage.spent, 500);

    env.ledger().set_sequence_number(100);
    let usage2 = client.get_spend_usage(&asset);
    assert_eq!(usage2.window_id, 1);
    assert_eq!(usage2.spent, 0);
}

// ==========================================================================
// Real __check_auth integration tests (no mock_all_auths)
// ==========================================================================

use ed25519_dalek::{Signer as DalekSigner, SigningKey as Ed25519SigningKey};
use ml_dsa::{Generate, MlDsa44, MlDsa65, MlDsa87, SigningKey as MlDsaSigningKey};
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

    fn sign(&self, payload: &[u8; 32]) -> [u8; 64] {
        self.signing_key.sign(payload).to_bytes()
    }

    fn initial_signer(&self, env: &Env, role: SignerRole) -> InitialSigner {
        InitialSigner {
            id: BytesN::from_array(env, &self.signer_id),
            kind: SignerKind::Ed25519,
            role,
        }
    }

    fn make_signature(&self, env: &Env, payload: &[u8; 32]) -> SignerSignature {
        let sig_bytes = self.sign(payload);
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
}

struct MlDsa87Signer {
    sk: MlDsaSigningKey<MlDsa87>,
    pk_bytes: std::vec::Vec<u8>,
    pk_hash: [u8; 32],
}

impl MlDsa87Signer {
    fn generate() -> Self {
        let sk = MlDsaSigningKey::<MlDsa87>::generate();
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = sk.as_ref();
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
            kind: SignerKind::MlDsa87,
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

// === Test 1: Hybrid Ed25519 + ML-DSA-65 transfer succeeds ===

#[test]
fn test_check_auth_hybrid_ed25519_and_mldsa65_transfer_succeeds() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed_signer = Ed25519Signer::generate();
    let pq_signer = MlDsa65Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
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
        ed_signer.initial_signer(&env, SignerRole::Owner),
        pq_signer.initial_signer(&env, SignerRole::Owner),
    ];
    let auth_mode = AuthMode::HybridRequired(HybridRequiredConfig {
        min_ed25519: 1,
        min_mldsa: 1,
    });

    let (vault_addr, _client) = deploy_vault_no_mock(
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

    let payload = [1u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed_signer.make_signature(&env, &payload),
        pq_signer.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 500),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Ok(()));
}

// === Test 2: Hybrid MlDsa44 + MlDsa87 succeeds ===

#[test]
fn test_check_auth_hybrid_mldsa44_and_mldsa87_succeeds() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let pq44 = MlDsa44Signer::generate();
    let pq87 = MlDsa87Signer::generate();
    let ed = Ed25519Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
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
        pq44.initial_signer(&env, SignerRole::Owner),
        pq87.initial_signer(&env, SignerRole::Owner),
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

    let payload = [2u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq44.make_signature(&env, &payload),
        pq87.make_signature(&env, &payload),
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
    assert_eq!(result, Ok(()));
}

// === Test 3: PostQuantumOnly mode succeeds ===

#[test]
fn test_check_auth_post_quantum_only_mode_succeeds() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let pq65 = MlDsa65Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
    let token_addr = sac.address();
    let recipient = Address::generate(&env);

    let policy = AssetPolicy {
        limit: 10_000,
        window_ledgers: 100,
        allowlist_enabled: false,
    };
    let initial_policy = InitialAssetPolicy {
        asset: token_addr.clone(),
        policy,
        allowlist: Vec::new(&env),
    };

    let signers = vec![&env, pq65.initial_signer(&env, SignerRole::Owner)];
    let auth_mode = AuthMode::PostQuantumOnly(PostQuantumOnlyConfig { min_mldsa: 1 });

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

    let payload = [3u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![pq65.make_signature(&env, &payload)];
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    let contexts = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 200),
    ];

    let result = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn,
        sig_vec.into_val(&env),
        &contexts,
    );
    assert_eq!(result, Ok(()));
}

// === Test 4: Spend limit resets on new window ===

#[test]
fn test_check_auth_spend_limit_resets_on_new_window() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed = Ed25519Signer::generate();
    let pq = MlDsa65Signer::generate();

    let token_admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
    let token_addr = sac.address();
    let recipient = Address::generate(&env);

    let policy = AssetPolicy {
        limit: 1000,
        window_ledgers: 100,
        allowlist_enabled: false,
    };
    let initial_policy = InitialAssetPolicy {
        asset: token_addr.clone(),
        policy,
        allowlist: Vec::new(&env),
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
    sac_admin.mint(&vault_addr, &100_000);
    env.set_auths(&[]);

    env.ledger().set_sequence_number(100);

    let payload1 = [4u8; 32];
    let payload_bn1 = BytesN::from_array(&env, &payload1);

    let mut sigs1 = std::vec![
        ed.make_signature(&env, &payload1),
        pq.make_signature(&env, &payload1),
    ];
    sort_signatures(&mut sigs1);

    let contexts1 = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 1000),
    ];

    let result1 = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn1,
        Vec::from_slice(&env, &sigs1).into_val(&env),
        &contexts1,
    );
    assert_eq!(result1, Ok(()));

    let payload2 = [5u8; 32];
    let payload_bn2 = BytesN::from_array(&env, &payload2);
    let mut sigs2 = std::vec![
        ed.make_signature(&env, &payload2),
        pq.make_signature(&env, &payload2),
    ];
    sort_signatures(&mut sigs2);

    let contexts2 = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 1),
    ];

    let result2 = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn2,
        Vec::from_slice(&env, &sigs2).into_val(&env),
        &contexts2,
    );
    assert_eq!(result2, Err(Ok(VaultError::SpendingLimitExceeded)));

    env.ledger().set_sequence_number(200);

    let payload3 = [6u8; 32];
    let payload_bn3 = BytesN::from_array(&env, &payload3);
    let mut sigs3 = std::vec![
        ed.make_signature(&env, &payload3),
        pq.make_signature(&env, &payload3),
    ];
    sort_signatures(&mut sigs3);

    let contexts3 = vec![
        &env,
        make_transfer_context(&env, &token_addr, &vault_addr, &recipient, 500),
    ];

    let result3 = env.try_invoke_contract_check_auth::<VaultError>(
        &vault_addr,
        &payload_bn3,
        Vec::from_slice(&env, &sigs3).into_val(&env),
        &contexts3,
    );
    assert_eq!(result3, Ok(()));
}

// === Test 5: Owner governance tier succeeds ===

#[test]
fn test_check_auth_owner_governance_tier_succeeds() {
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

    let payload = [7u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let mut sigs = std::vec![
        ed.make_signature(&env, &payload),
        pq.make_signature(&env, &payload),
    ];
    sort_signatures(&mut sigs);
    let sig_vec: Vec<SignerSignature> = Vec::from_slice(&env, &sigs);

    for fn_name in &["propose_action", "cancel_proposal", "veto_recovery"] {
        let contexts = vec![&env, make_self_call_context(&env, &vault_addr, fn_name)];
        let result = env.try_invoke_contract_check_auth::<VaultError>(
            &vault_addr,
            &payload_bn,
            sig_vec.clone().into_val(&env),
            &contexts,
        );
        assert_eq!(result, Ok(()), "failed for fn_name: {fn_name}");
    }
}

// === Test 6: Guardian recovery tier succeeds ===

#[test]
fn test_check_auth_guardian_recovery_tier_succeeds() {
    let env = Env::default();
    let verifier_addr = register_verifier(&env);

    let ed_owner = Ed25519Signer::generate();
    let pq_owner = MlDsa65Signer::generate();
    let pq_guardian = MlDsa44Signer::generate();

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
    let gc = GuardianConfig {
        enabled: true,
        threshold: 1,
        delay_ledgers: 200,
    };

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

    let payload = [8u8; 32];
    let payload_bn = BytesN::from_array(&env, &payload);

    let sigs = std::vec![pq_guardian.make_signature(&env, &payload)];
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
    assert_eq!(result, Ok(()));
}
