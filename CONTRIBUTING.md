# Contributing

Thanks for looking. This is a small, unaudited, dev/testnet-oriented toolkit, so the bar is simple: keep it small, keep claims honest, and do not add cryptography of your own.

## Ground rules

- **No hand-rolled primitives.** Cryptography comes from `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, and Node's built-in `crypto`. A pull request that implements a signature scheme, hash, KDF, or cipher in this repo will not be merged.
- **No inflated claims.** Documentation and code comments must not say audited, quantum-proof, or that this protects funds by itself. If a change narrows a guarantee, say so in the same pull request.
- **Never handle users' EVM private keys.** EVM signatures come from a wallet `signMessage` callback or an external wallet. Do not add a flag, environment variable, or config field that accepts an EVM private key or seed phrase.
- **Formats are versioned.** If you change the statement encoding, attestation format, or keystore format, bump the version, keep strict validation, and add tests that old or malformed input is rejected rather than silently re-interpreted.
- **No secrets anywhere.** Test fixtures use throwaway keys generated for tests. Never commit a real key, keystore, password, or seed phrase, and never paste one into an issue. See [SECURITY.md](SECURITY.md).
- **No untested contracts.** v0.1 deliberately ships no Solidity. Contract work needs its own discussion, a full test suite, and clear labelling of what the contract does and does not verify on-chain.

## Getting set up

Requires Node >= 20.

```bash
git clone https://github.com/eddiedat111/pq-crypto-upgrade
cd pq-crypto-upgrade
npm ci
npm run build
npm test
```

Run `npm run bench` if you need local timings. Do not commit benchmark numbers as if they were universal; if a pull request depends on performance, state the machine and how you measured.

## Making a change

1. Open an issue first for anything that changes a format, adds a dependency, or widens scope. Small fixes and documentation corrections can go straight to a pull request.
2. Keep the change focused. One concern per pull request.
3. Add or update tests. For validation and verification code, negative tests matter most: expired statements, wrong namespace/account/purpose, tampered payloads, truncated or oversized keys and signatures, replayed nonces at the integrator layer, and keystores with the wrong password.
4. Update the documentation in the same pull request, including `README.vi.md` if you can — if you cannot, say so and someone else will follow up.
5. Make sure `npm run build` and `npm test` pass, and that no new dependency was added without discussion. Dependencies are a security surface here.

## Style

TypeScript, ESM, Node >= 20. Prefer plain functions and explicit types over frameworks. Validate inputs at the boundary and fail closed: when in doubt, reject. Error messages should say what was wrong without echoing secret material.

## Reporting bugs

Include the version or commit, Node version, operating system, the exact command or minimal code, what you expected, and what happened — with throwaway test keys only. Security problems go through [SECURITY.md](SECURITY.md), not a public issue with exploit details.

## License

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
