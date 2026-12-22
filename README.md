# LatticeKeep Contracts

**Testnet-Only and Unaudited (v0.1.0)**

Post-quantum hybrid treasury contracts for Stellar Protocol 30 (Soroban). LatticeKeep implements ML-DSA (FIPS 204) signature verification alongside Ed25519 for quantum-resistant asset custody.

## Contracts

### mldsa-verifier

OpenZeppelin Verifier ABI-compatible contract implementing ML-DSA signature verification at three security levels:

| Level    | Public Key | Signature |
| -------- | ---------- | --------- |
| ML-DSA-44 | 1,312 B   | 2,420 B   |
| ML-DSA-65 | 1,952 B   | 3,309 B   |
| ML-DSA-87 | 2,592 B   | 4,627 B   |

Verification is performed via Soroban host functions (`env.crypto().ml_dsa_{44,65,87}_verify()`), introduced in CAP-87.

### hybrid-vault

A `CustomAccountInterface` treasury vault combining Ed25519 and ML-DSA authentication:

- **Hybrid auth modes**: `HybridRequired` (both Ed25519 + ML-DSA) or `PostQuantumOnly`
- **Timelocked governance**: proposals with configurable timelock and grace periods
- **Spending policies**: per-asset windowed spend limits with allowlist enforcement
- **Guardian recovery**: ML-DSA-backed key recovery with owner veto window
- **Lockout prevention**: validates signer changes cannot brick the vault

## Build

```bash
# Prerequisites: Rust 1.97+, wasm32-unknown-unknown target
rustup target add wasm32-unknown-unknown

# Build
cargo build

# Test (61 tests across both contracts)
cargo test

# Build WASM for deployment
cargo build --target wasm32-unknown-unknown --release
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
│   ├── mldsa-verifier/     # ML-DSA signature verification
│   │   └── src/
│   │       ├── lib.rs       # Contract implementation
│   │       ├── types.rs     # Constants and data types
│   │       ├── errors.rs    # Error codes (1001-1005)
│   │       ├── events.rs    # Contract events
│   │       └── test.rs      # 21 tests incl. cross-runtime vectors
│   └── hybrid-vault/       # Hybrid treasury vault
│       └── src/
│           ├── lib.rs       # Constructor, entrypoints, views
│           ├── auth.rs      # CustomAccountInterface __check_auth
│           ├── governance.rs # Timelocked proposals
│           ├── recovery.rs  # Guardian recovery + veto
│           ├── policy.rs    # Spend policy enforcement
│           ├── types.rs     # All vault data types
│           ├── errors.rs    # Error codes (2001-2307)
│           ├── events.rs    # 17 contract events
│           ├── storage.rs   # Storage key enum
│           ├── test.rs      # 23 end-to-end tests
│           └── test_adversarial.rs # 17 security tests
├── vectors/                 # ML-DSA test vectors
├── scripts/                 # Deployment scripts
└── .github/workflows/       # CI pipeline
```

## Security

See [SECURITY.md](SECURITY.md). These contracts are **unaudited** and intended for **Testnet use only**. Do not use with real funds.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
