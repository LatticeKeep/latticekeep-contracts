#!/usr/bin/env bash
# deploy-testnet.sh — Deploy LatticeKeep contracts to Stellar Testnet ONLY.
# TESTNET ONLY — This script strictly refuses Mainnet deployment.
# Unaudited v0.1.0 — Do NOT use for real funds.

set -euo pipefail

NETWORK="${SOROBAN_NETWORK:-testnet}"

if [[ "$NETWORK" == "mainnet" || "$NETWORK" == "public" ]]; then
    echo "ERROR: Mainnet deployment is strictly prohibited."
    echo "LatticeKeep v0.1.0 is unaudited and for Testnet use only."
    exit 1
fi

SOROBAN_RPC_URL="${SOROBAN_RPC_URL:-https://soroban-testnet.stellar.org}"
SOROBAN_NETWORK_PASSPHRASE="${SOROBAN_NETWORK_PASSPHRASE:-Test SDF Network ; September 2015}"

echo "=== LatticeKeep Testnet Deployment ==="
echo "Network: $NETWORK"
echo "RPC URL: $SOROBAN_RPC_URL"
echo ""

SOURCE_ACCOUNT="${SOURCE_ACCOUNT:-}"
if [[ -z "$SOURCE_ACCOUNT" ]]; then
    echo "ERROR: SOURCE_ACCOUNT environment variable is required."
    echo "Set it to the secret key of a funded Testnet account."
    echo "Get testnet funds at: https://friendbot.stellar.org"
    exit 1
fi

MLDSA_CONTEXT="${MLDSA_CONTEXT:-LatticeKeep-v0.1.0}"

echo "Building contracts..."
cargo build --target wasm32-unknown-unknown --release -p mldsa-verifier
cargo build --target wasm32-unknown-unknown --release -p hybrid-vault

VERIFIER_WASM="target/wasm32-unknown-unknown/release/mldsa_verifier.wasm"
VAULT_WASM="target/wasm32-unknown-unknown/release/hybrid_vault.wasm"

if [[ ! -f "$VERIFIER_WASM" ]]; then
    echo "ERROR: Verifier WASM not found at $VERIFIER_WASM"
    exit 1
fi

if [[ ! -f "$VAULT_WASM" ]]; then
    echo "ERROR: Vault WASM not found at $VAULT_WASM"
    exit 1
fi

echo ""
echo "Deploying mldsa-verifier..."
VERIFIER_ID=$(stellar contract deploy \
    --wasm "$VERIFIER_WASM" \
    --source "$SOURCE_ACCOUNT" \
    --rpc-url "$SOROBAN_RPC_URL" \
    --network-passphrase "$SOROBAN_NETWORK_PASSPHRASE" \
    2>&1)

echo "Verifier contract ID: $VERIFIER_ID"

echo ""
echo "Initializing mldsa-verifier with context: $MLDSA_CONTEXT"
stellar contract invoke \
    --id "$VERIFIER_ID" \
    --source "$SOURCE_ACCOUNT" \
    --rpc-url "$SOROBAN_RPC_URL" \
    --network-passphrase "$SOROBAN_NETWORK_PASSPHRASE" \
    -- \
    __constructor \
    --context "$MLDSA_CONTEXT"

echo ""
echo "Deploying hybrid-vault..."
VAULT_ID=$(stellar contract deploy \
    --wasm "$VAULT_WASM" \
    --source "$SOURCE_ACCOUNT" \
    --rpc-url "$SOROBAN_RPC_URL" \
    --network-passphrase "$SOROBAN_NETWORK_PASSPHRASE" \
    2>&1)

echo "Vault contract ID: $VAULT_ID"

echo ""
echo "=== Deployment Summary ==="
echo "Network:      $NETWORK"
echo "Verifier ID:  $VERIFIER_ID"
echo "Vault ID:     $VAULT_ID"
echo ""
echo "WARNING: These contracts are UNAUDITED and for TESTNET USE ONLY."
echo "Do NOT use with real funds or on Mainnet."
