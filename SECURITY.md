# Security Policy

## Status

LatticeKeep contracts are currently deployed on the Stellar Testnet (Protocol 30 / CAP-87). They have not undergone a third-party security audit. The deploy scripts refuse Mainnet deployment.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | Testnet only       |

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly:

1. **Do NOT open a public issue.**
2. Use [GitHub Private Vulnerability Reporting](https://github.com/LatticeKeep/latticekeep-contracts/security/advisories/new) to file a confidential advisory.
3. Include a description of the vulnerability, steps to reproduce, and potential impact.
4. Allow reasonable time for a fix before public disclosure.

**Maintainer:** [@Mayorjeff](https://github.com/Mayorjeff)

## Scope

These contracts implement post-quantum ML-DSA (FIPS 204) signature verification and a hybrid Ed25519 + ML-DSA treasury vault on Soroban (Stellar Protocol 30). The security-relevant components include:

- ML-DSA signature verification at levels 44, 65, and 87
- Hybrid authentication combining Ed25519 and ML-DSA signatures
- Timelocked governance proposals with lockout prevention
- Guardian-based recovery with owner veto
- Windowed spend accounting and allowlist enforcement

## Known Limitations

- Contracts have not been audited by a third party
- ML-DSA host functions depend on Stellar Protocol 30 (CAP-87) availability
- No formal verification has been performed
- Test coverage, while extensive, does not guarantee correctness
