# LatticeKeep Contracts

[![CI](https://github.com/LatticeKeep/latticekeep-contracts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LatticeKeep/latticekeep-contracts/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Post-quantum hybrid treasury contracts for Stellar Protocol 30 (Soroban). LatticeKeep implements ML-DSA (FIPS 204) signature verification alongside Ed25519 for quantum-resistant asset custody.

**[Live App](https://latticekeep-app-gamma.vercel.app)** · **[Docs Portal](https://latticekeep-docs.vercel.app)** · **[SDK API Reference](https://latticekeep-docs.vercel.app/api/)** · **[SDK Repo](https://github.com/LatticeKeep/latticekeep-sdk)** · **[App Repo](https://github.com/LatticeKeep/latticekeep-app)**

---

## Architecture

LatticeKeep is a 3-layer stack: Soroban smart contracts, TypeScript SDK/CLI, and Next.js dashboard with Neon indexer.

```mermaid
graph TD
    subgraph "Soroban Contracts (this repo)"
        V["mldsa-verifier — ML-DSA-44/65/87 verification"]
        H["hybrid-vault — CustomAccountInterface"]
    end
    subgraph "TypeScript SDK"
        S["@latticekeep/sdk — XDR encoding, two-pass sim, CLI"]
    end
    subgraph "Next.js Dashboard"
        A["latticekeep-app — Vault UI, Neon indexer, Vercel"]
    end

    A -->|Soroban RPC| H
    S -->|XDR + Auth| H
    H -->|"cross-contract verify()"| V
```

## Live Testnet Artifacts

| Artifact | Value |
|----------|-------|
| Network | Stellar Testnet (Protocol 30 / CAP-87) |
| Passphrase | `Test SDF Network ; September 2015` |
| RPC | `https://soroban-testnet.stellar.org` |
| `mldsa-verifier` Contract | `CDPMUPPXH35FDY24TOUYAL5BVVGSNDAF6ZSZ2MKZUT2E5CJE525ITQQT` |
| `hybrid-vault` Wasm Hash | `b2ecc442c1a7d6ddec4eb1ddba3c2d949c6da76f18f205bcd103d08bde1111ac` |
| FIPS 204 Context | `latticekeep-mldsa-v1` |
| Live PoC Vault | [`CAMWUTVQ4ITWVUYENETSYDPRXEY3YIMNUW54PGL54WRCXP24LP3HWCHP`](https://latticekeep-app-gamma.vercel.app/dashboard/vaults/CAMWUTVQ4ITWVUYENETSYDPRXEY3YIMNUW54PGL54WRCXP24LP3HWCHP) |

### Verified Proof-of-Concept (9/9 proofs passed)

Hybrid spend fee: **57,347 stroops** (~0.0057 XLM).

**Positive proofs (5/5):**

| Step | Description | Transaction |
|------|------------|-------------|
| B | Vault Deploy | [`2119e3a6...`](https://stellar.expert/explorer/testnet/tx/2119e3a6108de903cf3daa41327eef80ce20e54705bb4ff5883c3fb3290b968b) |
| C | Fund (100 XLM) | [`9bfea836...`](https://stellar.expert/explorer/testnet/tx/9bfea836f66276005503108994b2a7663cf910fbf56a65e29cb76e11d00eaf21) |
| E | Hybrid Spend (10 XLM) | [`c920467f...`](https://stellar.expert/explorer/testnet/tx/c920467f0f60ab184277d74039081129622eda7451abab8558337860c1b04259) |
| G | Governance Proposal | [`4bc31e6c...`](https://stellar.expert/explorer/testnet/tx/4bc31e6c13d712b813c2a3eec80e7e7ee77b3014bfaac8c3fa3f25376a10a7f3) |
| G | Governance Execution | [`3d5bba8d...`](https://stellar.expert/explorer/testnet/tx/3d5bba8d820d4e7a3289e2f5f890ca06cf69789441e35176a6819f2600d7b873) |

**Negative proofs (4/4):** Transactions correctly rejected with expected error codes:

| Error | Scenario |
|-------|----------|
| `2109` (`InsufficientMlDsaThreshold`) | Missing ML-DSA signature on hybrid-required vault |
| `2207` (`SpendingLimitExceeded`) | Spend exceeds per-asset windowed limit |
| `2205` (`DestinationNotAllowlisted`) | Transfer to non-allowlisted destination |
| `2303` (`TimelockNotElapsed`) | Proposal execution before timelock expires |

---

## Contracts

### `mldsa-verifier`

OpenZeppelin Verifier ABI-compatible contract implementing ML-DSA signature verification at three security levels via Soroban host functions (`env.crypto().ml_dsa_{44,65,87}_verify()`), introduced in CAP-87.

| Level | Public Key | Signature |
|-------|-----------|-----------|
| ML-DSA-44 | 1,312 B | 2,420 B |
| ML-DSA-65 | 1,952 B | 3,309 B |
| ML-DSA-87 | 2,592 B | 4,627 B |

**Methods:**

| Method | Description |
|--------|------------|
| `__constructor(context: Bytes)` | Initialize with immutable FIPS 204 context string |
| `context() -> Bytes` | Return the stored context |
| `verify(key_data: Bytes, sig_data: Bytes) -> bool` | Verify an ML-DSA signature against a SHA-256 key commitment |
| `canonicalize_key(key_data: Bytes) -> Bytes` | SHA-256 hash of raw public key bytes |
| `batch_canonicalize_key(keys: Vec<Bytes>) -> Vec<Bytes>` | Batch SHA-256 hashing |

**Error codes (`VerifierError`):**

| Code | Name | Description |
|------|------|------------|
| 1001 | `InvalidContextLength` | Context string exceeds max length |
| 1002 | `NotInitialized` | Contract not yet initialized |
| 1003 | `InvalidKeyDataLength` | `key_data` is not 32 bytes |
| 1004 | `MalformedSignatureData` | `sig_data` XDR decoding failed |
| 1005 | `InvalidKeyOrSignatureLength` | Key/sig byte lengths don't match any ML-DSA level |

### `hybrid-vault`

A `CustomAccountInterface` treasury vault combining Ed25519 and ML-DSA authentication with timelocked governance, spending policies, and guardian recovery.

**Auth modes:**
- `HybridRequired` — both Ed25519 + ML-DSA signatures required (configurable thresholds)
- `PostQuantumOnly` — ML-DSA signatures only

**Features:**
- **Timelocked governance:** proposals with configurable timelock and grace periods
- **Spending policies:** per-asset windowed spend limits with allowlist enforcement
- **Guardian recovery:** ML-DSA-backed key recovery with owner veto window
- **Lockout prevention:** validates signer changes cannot brick the vault

**Methods:**

| Method | Description |
|--------|------------|
| `__constructor(...)` | Initialize vault with verifier, signers, auth mode, timelock, guardian config, and policies |
| `propose_action(action) -> u64` | Create a timelocked governance proposal |
| `execute_proposal(proposal_id)` | Execute after timelock elapses |
| `cancel_proposal(proposal_id)` | Cancel a pending proposal |
| `propose_recovery(new_owners) -> u64` | Guardian-initiated key recovery |
| `veto_recovery(recovery_id)` | Owner vetoes a recovery attempt |
| `execute_recovery(recovery_id)` | Execute recovery after veto window |
| `get_config() -> VaultConfig` | View vault configuration |
| `get_signer(signer_id) -> SignerRecord` | View a specific signer |
| `get_signer_ids() -> Vec<BytesN<32>>` | List all signer IDs |
| `list_signers() -> Vec<SignerRecord>` | List all signers with details |
| `get_asset_policy(asset) -> AssetPolicy` | View per-asset spending policy |
| `get_proposal(id) -> ProposalRecord` | View a governance proposal |
| `get_recovery(id) -> RecoveryRecord` | View a recovery record |
| `is_allowlisted(asset, dest) -> bool` | Check if destination is in allowlist |
| `get_spend_usage(asset) -> SpendWindowState` | View current spend window usage |

**Error codes (`VaultError`):**

| Code | Name | Description |
|------|------|------------|
| 2001 | `InvalidThreshold` | Ed25519/ML-DSA threshold out of range |
| 2002 | `InvalidTimelock` | Timelock or grace period below minimum |
| 2003 | `InvalidGuardianConfig` | Guardian config invalid |
| 2004 | `TooManySigners` | Exceeds `MAX_SIGNERS` |
| 2005 | `DuplicateSigner` | Duplicate signer ID in initializer |
| 2006 | `SignerNotFound` | Signer ID not registered |
| 2007 | `LockoutPrevented` | Change would brick the vault |
| 2008 | `TooManyInitialPolicies` | Exceeds `MAX_INITIAL_POLICIES` |
| 2009 | `DuplicateInitialAsset` | Same asset listed twice in init |
| 2010 | `TooManyInitialAllowlistEntries` | Exceeds `MAX_INITIAL_ALLOWLIST_PER_ASSET` |
| 2011 | `ArithmeticOverflow` | Arithmetic overflow in computation |
| 2101 | `EmptySignatures` | No signatures provided |
| 2102 | `DuplicateOrUnsortedSigner` | Signatures not sorted by signer ID |
| 2103 | `UnknownSigner` | Signer not registered in vault |
| 2104 | `RoleMismatch` | Signer role doesn't match signature type |
| 2105 | `InvalidEd25519SigLength` | Ed25519 signature not 64 bytes |
| 2106 | `MlDsaVerificationFailed` | ML-DSA verification returned false |
| 2107 | `MlDsaKindMismatch` | ML-DSA level doesn't match signer's registered kind |
| 2108 | `InsufficientEd25519Threshold` | Not enough Ed25519 signatures |
| 2109 | `InsufficientMlDsaThreshold` | Not enough ML-DSA signatures |
| 2110 | `InsufficientGuardianThreshold` | Not enough guardian signatures |
| 2111 | `MissingMlDsaGuardian` | Recovery requires at least one ML-DSA guardian |
| 2201 | `EmptyAuthContexts` | No auth contexts provided |
| 2202 | `UnauthorizedContext` | Context not authorized for this operation |
| 2203 | `MixedContextTier` | Mixed spending/governance contexts in one call |
| 2204 | `AssetNotConfigured` | No spending policy for this asset |
| 2205 | `DestinationNotAllowlisted` | Transfer destination not in allowlist |
| 2206 | `InvalidTransferAmount` | Transfer amount is zero or negative |
| 2207 | `SpendingLimitExceeded` | Spend exceeds windowed limit |
| 2208 | `InvalidPolicy` | Malformed policy configuration |
| 2301 | `ProposalNotFound` | No proposal with this ID |
| 2302 | `ProposalNotPending` | Proposal already executed/cancelled |
| 2303 | `TimelockNotElapsed` | Timelock period not yet passed |
| 2304 | `ProposalExpired` | Proposal past grace period |
| 2305 | `RecoveryDisabled` | Guardian recovery not enabled |
| 2306 | `RecoveryNotFound` | No recovery with this ID |
| 2307 | `InvalidRecoveryOwners` | Invalid new owners in recovery |

---

## Build & Test

```bash
# Prerequisites: Rust 1.97+, wasm32v1-none target
rustup target add wasm32v1-none

# Format check
cargo fmt --all -- --check

# Lint
cargo clippy --all-targets -- -D warnings

# Test (88 tests: 21 verifier + 34 vault e2e + 33 adversarial)
cargo test

# Build WASM for deployment
stellar contract build
```

## Deploy (Testnet Only)

```bash
export SOURCE_ACCOUNT="S..."  # Funded Testnet secret key
./scripts/deploy-testnet.sh
```

The deploy script strictly refuses Mainnet deployment.

## Project Structure

```
latticekeep-contracts/
├── crates/
│   ├── mldsa-verifier/        # ML-DSA signature verification
│   │   └── src/
│   │       ├── lib.rs          # Contract implementation
│   │       ├── types.rs        # Constants and data types
│   │       ├── errors.rs       # Error codes (1001-1005)
│   │       ├── events.rs       # Contract events
│   │       └── test.rs         # 21 tests incl. cross-runtime vectors
│   └── hybrid-vault/          # Hybrid treasury vault
│       └── src/
│           ├── lib.rs          # Constructor, entrypoints, views
│           ├── auth.rs         # CustomAccountInterface __check_auth
│           ├── governance.rs   # Timelocked proposals
│           ├── recovery.rs     # Guardian recovery + veto
│           ├── policy.rs       # Spend policy enforcement
│           ├── types.rs        # All vault data types
│           ├── errors.rs       # Error codes (2001-2307)
│           ├── events.rs       # 17 contract events
│           ├── storage.rs      # Storage key enum
│           ├── test.rs         # 34 end-to-end tests
│           └── test_adversarial.rs  # 33 security tests
├── vectors/                    # ML-DSA test vectors
├── scripts/                    # Deployment scripts
└── .github/workflows/          # CI pipeline
```

## Security

See [SECURITY.md](SECURITY.md) for the security policy, threat model, and vulnerability reporting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Maintainer & Contact

- **Maintainer:** [@Mayorjeff](https://github.com/Mayorjeff)
- **Issues & Discussions:** [GitHub Issues](https://github.com/LatticeKeep/latticekeep-contracts/issues)
- **Security Reports:** [Private Vulnerability Reporting](https://github.com/LatticeKeep/latticekeep-contracts/security/advisories/new) — see [SECURITY.md](SECURITY.md)

## License

MIT
