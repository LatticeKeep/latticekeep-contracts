# Contributing to LatticeKeep Contracts

Thank you for your interest in contributing to LatticeKeep.

## Getting Started

### Prerequisites

- Rust 1.97+ with `wasm32-unknown-unknown` target
- Stellar CLI (`stellar`) for Testnet deployment

### Setup

```bash
git clone https://github.com/LatticeKeep/latticekeep-contracts.git
cd latticekeep-contracts
cargo build
cargo test
```

### Checks

All contributions must pass the green gate before merging:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Conventions

- **Commits**: Use [Conventional Commits](https://www.conventionalcommits.org/) format
- **No `unwrap()`/`expect()` outside `#[cfg(test)]`**
- **No floating-point types** (`f32`, `f64`)
- **No raw ML-DSA keys or signatures in events** — emit hashes only

## Pull Requests

1. Fork the repository
2. Create a feature branch from `main`
3. Ensure all checks pass
4. Open a PR with a clear description of your changes

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting. Do not open public issues for security concerns.

## License

By contributing, you agree that your contributions will be licensed under the same terms as the project.
