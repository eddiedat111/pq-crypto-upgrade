# Security policy

## Audit status

**v0.1 is unaudited and dev/testnet-oriented.** No independent security review has been done on this project — not on the statement encoding, the attestation format, the keystore handling, or the CLI.

The cryptographic primitives come from `@noble/post-quantum` (ML-DSA-65, FIPS 204), `@noble/curves` (secp256k1), `@noble/hashes`, and Node's built-in `crypto` (scrypt + AES-256-GCM for the keystore). Using established primitives removes one class of mistake; it does not make the composition around them correct, and it is not an audit.

This project does not claim to be quantum-proof, and it does not protect funds by itself. An attestation alone does not change Bitcoin or Ethereum protocol rules, and it protects nothing unless a wallet, account contract, or chain enforces it. See [docs/threat-model.md](docs/threat-model.md) for assumptions and what is out of scope.

Formats may change before v1.0. Only the latest release is supported; older versions do not receive security fixes.

## Reporting a vulnerability

Please report security problems privately through **GitHub security advisories** for this repository (Security tab → Report a vulnerability) if that is available to you.

If private reporting is not available, open a GitHub issue that says only that you have a security report and how to reach you — do not put exploit details for an unpatched issue in a public issue if you can avoid it. For problems that are not sensitive (hardening suggestions, documentation that overstates a guarantee, unsafe defaults), a normal public issue is fine and welcome.

A useful report includes:

- the version or commit,
- what an attacker gains, and what they need to already have,
- minimal reproduction steps using throwaway test keys,
- whether the issue is in this project or in a dependency.

Please give maintainers a reasonable chance to fix an issue before publishing details. There is no bug bounty and no guaranteed response time; this is a small open-source project.

## Never send secrets

**Never include a real secret key, keystore file, keystore password, seed phrase, or EVM private key in an issue, advisory, pull request, log, or screenshot** — not even a redacted-looking one, and not even if someone claiming to be a maintainer asks. Maintainers will never ask for your keys.

Reproduce problems with freshly generated test keys that hold nothing. If a real key may have been exposed, treat it as compromised: move anything it controls to a new key, and rotate or revoke the old one (see [migration playbooks](docs/migration-playbooks.md#key-rotation-and-revocation)).

## Using this tool safely

- The CLI never needs your EVM private key. It prints a message for your wallet to sign. Any version or fork that asks you to paste an EVM private key or seed phrase should be treated as hostile.
- Read attestation messages before signing them, and check the chain, account, and public-key fingerprint.
- Keep `PQ_CRYPTO_PASSWORD` out of shell history, CI logs, and shared environments. `--unencrypted` keystores are for development only.
- Private key files are written `0600` on POSIX and are not overwritten by default; that does not protect a key on a compromised machine, in a backup, or in version control.
- Verifiers must track used nonces themselves. The library checks statement fields and expiry, not whether a statement has been seen before.
- Verify what you installed: build from source you have inspected, and check dependency changes in `package-lock.json` before upgrading.
