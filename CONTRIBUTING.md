# Contributing

This is a small, unaudited, dev/testnet-oriented toolkit. Keep it small, keep claims accurate, and do not add cryptography of your own.

Anyone can contribute. You do not need an invitation, and you do not need to ask before fixing a typo or a broken command. Open work is in [issues](https://github.com/eddiedat111/pq-crypto-upgrade/issues), with smaller tasks labelled `good first issue`. Questions about design belong in [Discussions](https://github.com/eddiedat111/pq-crypto-upgrade/discussions). Conduct is covered in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Work that fits here: tests, documentation, examples, wallet and chain integrations that keep private keys in the wallet, and research notes with sources and measurements. Work that does not fit: new cryptographic primitives, custody or wallet features, token or trading code, untested contracts, and changes that make the documentation claim more than the code does.

## Rules

- No hand-rolled primitives. Cryptography comes from `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, and Node's built-in `crypto`. A pull request that implements a signature scheme, hash, KDF, or cipher in this repo will not be merged.
- No inflated claims. Documentation and code comments must not say audited, quantum-proof, or that this protects funds by itself. If a change narrows a guarantee, say so in the same pull request.
- Never handle users' EVM private keys. EVM signatures come from a wallet `signMessage` callback or an external wallet. Do not add a flag, environment variable, or config field that accepts an EVM private key or seed phrase.
- Formats are versioned. If you change the statement encoding, attestation format, or keystore format, bump the version, keep strict validation, and add tests that old or malformed input is rejected rather than silently re-interpreted.
- No secrets anywhere. Test fixtures use throwaway keys generated for tests. Never commit a real key, keystore, password, or seed phrase, and never paste one into an issue. See [SECURITY.md](SECURITY.md).
- No untested contracts. v0.1 deliberately ships no Solidity. Contract work needs its own discussion, a full test suite, and clear labelling of what the contract does and does not verify on-chain.

## Getting set up

Requires Node >= 20. Fork the repository on GitHub first, then clone your fork:

```bash
git clone https://github.com/YOUR-USERNAME/pq-crypto-upgrade
cd pq-crypto-upgrade
git remote add upstream https://github.com/eddiedat111/pq-crypto-upgrade
npm ci
npm test
```

The tests should pass before you change anything. If they do not, open a bug report with your Node version and the failing output instead of working around it.

Run `npm run bench` if you need local timings. Do not commit benchmark numbers as if they were universal; if a pull request depends on performance, state the machine and how you measured.

## Making a change

1. If you want an existing issue, comment on it so two people do not write the same code. There is no assignment process beyond that comment, and an issue with no progress for a few weeks is open again.
2. Open an issue first for anything that changes a format, adds a dependency, or widens scope. Small fixes and documentation corrections can go straight to a pull request.
3. Work on a branch in your fork, and keep the change focused. One concern per pull request.
4. Add or update tests. For validation and verification code, negative tests matter most: expired statements, wrong namespace/account/purpose, tampered payloads, truncated or oversized keys and signatures, replayed nonces at the integrator layer, and keystores with the wrong password.
5. Update the documentation in the same pull request, including `README.vi.md` if you can. If you cannot, say so and someone else will follow up.
6. Make sure `npm run typecheck` and `npm test` pass, and that no new dependency was added without discussion. Dependencies are a security surface here. Continuous integration is not running yet, so the test output in your pull request is what a reviewer has to go on.
7. Push the branch to your fork and open a pull request against `main`. The template asks for the security effect and the test count. A maintainer reviews and merges; nothing merges automatically.

## Style

TypeScript, ESM, Node >= 20. Prefer plain functions and explicit types over frameworks. Validate inputs at the boundary and fail closed: when in doubt, reject. Error messages should say what was wrong without echoing secret material.

## Reporting bugs

Include the version or commit, Node version, operating system, the exact command or minimal code, what you expected, and what happened. Use throwaway test keys only. Security problems go through [SECURITY.md](SECURITY.md), not a public issue with exploit details.

## License

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
