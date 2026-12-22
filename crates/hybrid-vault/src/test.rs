extern crate std;

use soroban_sdk::testutils::{Address as _, BytesN as _, Ledger};
use soroban_sdk::{vec, Address, BytesN, Env, Vec};

use crate::errors::VaultError;
use crate::types::{
    AssetPolicy, AuthMode, GuardianConfig, HybridRequiredConfig, InitialAssetPolicy, InitialSigner,
    PostQuantumOnlyConfig, ProposalAction, ProposalStatus, SignerKind, SignerRole,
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
    assert!(client.is_allowed(&asset, &dest));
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

    assert!(!client.is_allowed(&asset, &dest));

    let proposal_id = client.propose_action(&ProposalAction::SetAllowlist(
        asset.clone(),
        dest.clone(),
        true,
    ));

    env.ledger()
        .set_sequence_number(env.ledger().sequence() + 11);
    client.execute_proposal(&proposal_id);

    assert!(client.is_allowed(&asset, &dest));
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
