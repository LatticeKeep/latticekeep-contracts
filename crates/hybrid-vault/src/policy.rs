use soroban_sdk::{Address, Env};

use crate::errors::VaultError;
use crate::events::SpendAuthorized;
use crate::storage::VaultDataKey;
use crate::types::{
    AssetPolicy, SpendWindowState, PERSISTENT_TTL_EXTEND_TO, PERSISTENT_TTL_THRESHOLD,
};

pub fn enforce_spend_policy(
    env: &Env,
    asset: &Address,
    destination: &Address,
    amount: i128,
) -> Result<(), VaultError> {
    let policy_key = VaultDataKey::AssetPolicy(asset.clone());
    let policy: AssetPolicy = env
        .storage()
        .persistent()
        .get(&policy_key)
        .ok_or(VaultError::AssetNotConfigured)?;
    env.storage().persistent().extend_ttl(
        &policy_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );

    if policy.allowlist_enabled {
        let allowlist_key = VaultDataKey::Allowlist(asset.clone(), destination.clone());
        let allowed: bool = env
            .storage()
            .persistent()
            .get(&allowlist_key)
            .unwrap_or(false);
        if !allowed {
            return Err(VaultError::DestinationNotAllowlisted);
        }
        env.storage().persistent().extend_ttl(
            &allowlist_key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );
    }

    let window_id = (env.ledger().sequence() as u64) / (policy.window_ledgers as u64);

    let spend_key = VaultDataKey::SpendWindow(asset.clone());
    let current_spent = match env
        .storage()
        .persistent()
        .get::<_, SpendWindowState>(&spend_key)
    {
        Some(state) if state.window_id == window_id => state.spent,
        _ => 0i128,
    };

    let new_spent = current_spent
        .checked_add(amount)
        .ok_or(VaultError::ArithmeticOverflow)?;

    if new_spent > policy.limit {
        return Err(VaultError::SpendingLimitExceeded);
    }

    let new_state = SpendWindowState {
        window_id,
        spent: new_spent,
    };
    env.storage().persistent().set(&spend_key, &new_state);
    env.storage().persistent().extend_ttl(
        &spend_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );

    SpendAuthorized {
        asset: asset.clone(),
        destination: destination.clone(),
        amount,
        window_spent: new_spent,
    }
    .publish(env);

    Ok(())
}
