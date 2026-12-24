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
MLDSA_CONTEXT="${MLDSA_CONTEXT:-latticekeep-mldsa-v1}"

echo "=== LatticeKeep Testnet Deployment ==="
echo "Network:  $NETWORK"
echo "RPC URL:  $SOROBAN_RPC_URL"
echo "Context:  $MLDSA_CONTEXT"
echo ""

# --- Source account setup ---
SOURCE="${SOURCE_ACCOUNT:-}"

if [[ -z "$SOURCE" ]]; then
    IDENTITY="latticekeep-deployer"
    if stellar keys address "$IDENTITY" &>/dev/null; then
        echo "Reusing existing CLI identity: $IDENTITY"
        stellar keys fund "$IDENTITY" --network testnet 2>/dev/null || true
    else
        echo "Creating and funding CLI identity: $IDENTITY"
        stellar keys generate "$IDENTITY" --network testnet --fund
    fi
    SOURCE="$IDENTITY"
fi

DEPLOYER_ADDRESS=$(stellar keys address "$SOURCE" 2>/dev/null || echo "$SOURCE")
echo "Deployer: $DEPLOYER_ADDRESS"
echo ""

# --- Hex-encode context for Soroban Bytes arg ---
MLDSA_CONTEXT_HEX=$(printf '%s' "$MLDSA_CONTEXT" | od -An -tx1 | tr -d ' \n')

# --- Build contracts ---
echo "Building contracts with stellar contract build..."
stellar contract build

VERIFIER_WASM="target/wasm32v1-none/release/mldsa_verifier.wasm"
VAULT_WASM="target/wasm32v1-none/release/hybrid_vault.wasm"

if [[ ! -f "$VERIFIER_WASM" ]]; then
    echo "ERROR: Verifier WASM not found at $VERIFIER_WASM"
    exit 1
fi

if [[ ! -f "$VAULT_WASM" ]]; then
    echo "ERROR: Vault WASM not found at $VAULT_WASM"
    exit 1
fi

echo "Verifier WASM: $VERIFIER_WASM ($(wc -c < "$VERIFIER_WASM") bytes)"
echo "Vault WASM:    $VAULT_WASM ($(wc -c < "$VAULT_WASM") bytes)"
echo ""

# --- Deploy mldsa-verifier with constructor args at deploy time ---
echo "Deploying mldsa-verifier (context: $MLDSA_CONTEXT)..."
VERIFIER_ID=$(stellar contract deploy \
    --wasm "$VERIFIER_WASM" \
    --source-account "$SOURCE" \
    --rpc-url "$SOROBAN_RPC_URL" \
    --network-passphrase "$SOROBAN_NETWORK_PASSPHRASE" \
    -- \
    --context "$MLDSA_CONTEXT_HEX")

echo "Verifier contract ID: $VERIFIER_ID"
echo ""

# --- Verify deployed verifier ---
echo "Verifying deployed verifier context..."
RETURNED_CONTEXT=$(stellar contract invoke \
    --id "$VERIFIER_ID" \
    --source-account "$SOURCE" \
    --rpc-url "$SOROBAN_RPC_URL" \
    --network-passphrase "$SOROBAN_NETWORK_PASSPHRASE" \
    -- \
    context)

echo "Returned context: $RETURNED_CONTEXT"
echo ""

# --- Upload hybrid-vault WASM ---
echo "Uploading hybrid-vault WASM..."
VAULT_WASM_HASH=$(stellar contract upload \
    --wasm "$VAULT_WASM" \
    --source-account "$SOURCE" \
    --rpc-url "$SOROBAN_RPC_URL" \
    --network-passphrase "$SOROBAN_NETWORK_PASSPHRASE")

echo "Vault WASM hash: $VAULT_WASM_HASH"
echo ""

# --- Summary ---
echo "==========================================="
echo "  LatticeKeep Testnet Deployment Summary"
echo "==========================================="
echo ""
echo "DEPLOYER_ADDRESS=$DEPLOYER_ADDRESS"
echo "MLDSA_CONTEXT=$MLDSA_CONTEXT"
echo "NEXT_PUBLIC_VERIFIER_CONTRACT_ID=$VERIFIER_ID"
echo "NEXT_PUBLIC_VAULT_WASM_HASH=$VAULT_WASM_HASH"
echo ""
echo "StellarExpert: https://stellar.expert/explorer/testnet/contract/$VERIFIER_ID"
echo ""
echo "WARNING: These contracts are UNAUDITED and for TESTNET USE ONLY."
echo "Do NOT use with real funds or on Mainnet."
