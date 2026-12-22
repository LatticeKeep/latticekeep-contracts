# Security Policy

## Status: Testnet-Only and Unaudited (v0.1.0)

**LatticeKeep contracts have NOT been audited.** They are experimental software intended for Stellar Testnet use only. Do NOT deploy to Mainnet or use with real funds.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | Testnet only       |

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly:

1. **Do NOT open a public issue.**
2. Email security concerns to the maintainers via the repository's Security tab on GitHub.
3. Include a description of the vulnerability, steps to reproduce, and potential impact.
4. Allow reasonable time for a fix before public disclosure.

## Scope

These contracts implement post-quantum ML-DSA (FIPS 204) signature verification and a hybrid Ed25519 + ML-DSA treasury vault on Soroban (Stellar Protocol 30). The security-relevant components include:

- ML-DSA signature verification at levels 44, 65, and 87
- Hybrid authentication combining Ed25519 and ML-DSA signatures
- Timelocked governance proposals with lockout prevention
- Guardian-based recovery with owner veto
- Windowed spend accounting and allowlist enforcement

## Known Limitations

- Contracts are unaudited and may contain vulnerabilities
- ML-DSA host functions depend on Stellar Protocol 30 (CAP-87) availability
- No formal verification has been performed
- Test coverage, while extensive, does not guarantee correctness
