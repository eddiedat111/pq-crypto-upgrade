# Threat model

What this project is defending against, what it assumes, and what it does not cover. If your situation does not match the assumptions, the conclusions do not transfer.

v0.1 is unaudited and dev/testnet-oriented. It is not quantum-proof, and it does not protect funds by itself.

## The quantum threat to signatures

**Shor's algorithm** solves integer factorisation and discrete logarithms in polynomial time on a sufficiently large, fault-tolerant quantum computer. That is the problem ECDSA (secp256k1, as used by Bitcoin and Ethereum), Ed25519 (as used by Solana), Schnorr signatures, and RSA rely on. Given a public key, such a machine could derive the private key and forge signatures.

Three qualifications matter:

- **The machine does not exist yet, and timelines are uncertain.** Estimates for a cryptographically relevant quantum computer vary widely and move with error-correction and hardware progress. This project makes no prediction. The reason to work on migration now is that migrating an ecosystem — consensus changes, wallets, hardware, user behaviour — takes years, and the binding between an old key and a new one has to be made while the old scheme is still trusted.
- **Shor needs the public key.** Where only a hash of a public key is public, there is nothing to run Shor on until the key is revealed. Where public keys are on-chain or addresses are reused, they are already available. See the Bitcoin section of [migration-playbooks.md](migration-playbooks.md#d-bitcoin-limits).
- **Symmetric cryptography is a different story.** Grover's algorithm gives a quadratic speedup for search, which is addressed by parameter sizes rather than by replacing the primitive. Hashes and AES are not broken by Shor. That is why the keystore here uses scrypt + AES-256-GCM and fingerprints are SHA-256, while the signature scheme is the part that changes.

ML-DSA-65 (FIPS 204) is a lattice-based signature scheme standardised by NIST and believed to resist known classical and quantum attacks at its parameter level. "Believed to resist known attacks" is the accurate phrase. Lattice schemes are younger than ECDSA, cryptanalysis continues, and a standard is not a proof. Hybrid designs exist partly for this reason: requiring both a classical and a post-quantum signature means an attacker has to break both.

## Harvest now, decrypt later: signatures vs encryption

"Harvest now, decrypt later" is often quoted for signatures, where it mostly does not apply in the same way.

- **Encryption:** the threat is real and retroactive. Traffic recorded today can be decrypted years later if the key exchange falls, so data that must stay secret for a long time needs post-quantum protection now, before the machine exists.
- **Signatures:** there is no secret in a signature to recover later, and a signature verified today does not become invalid retroactively in a way that un-spends a confirmed transaction. The threat is **future forgery**: once private keys can be derived from public keys, an attacker can sign new transactions as you.

The overlap is that public keys are being recorded now, permanently, on public chains. An attacker does not need to collect anything in secret; the target list is the chain itself. So the practical conclusion for signatures is not "everything is already lost" but "exposed keys cannot be un-exposed, and migration has to finish before forgery is practical." Long-lived, high-value, exposed keys are the priority, and dormant coins whose owners never migrate are a policy problem for each chain, not something a library can solve.

## What this project tries to provide

- ML-DSA-65 key generation, signing, and verification using `@noble/post-quantum`, with a SHA-256 public-key fingerprint.
- Statements that cannot be re-interpreted across contexts: versioned, deterministic, length-prefixed encoding with domain separation over purpose, namespace, account, nonce, issued-at, expiry, and payload, with strict validation.
- A hybrid attestation that binds an EVM account to an ML-DSA public key with signatures from both sides, where the EVM signature is over a human-readable EIP-191 message and the EVM private key never enters this tool.
- Keystore handling that avoids obvious mistakes: scrypt + AES-256-GCM, password from `PQ_CRYPTO_PASSWORD`, `0600` private key files on POSIX, no overwrite by default.

## Assumptions

- `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, and Node's `crypto` are correct, and the versions you installed are the ones you intended. Check `package-lock.json` changes.
- The operating system provides a sound random number generator, and the machine generating or using a secret key is not compromised.
- Secret keys, keystore passwords, and backups are kept secret. `0600` does not help against malware running as you, a stolen unencrypted backup, or a key committed to git.
- The classical signature scheme is still trustworthy **at the moment an attestation or migration is made**. A binding created after ECDSA is broken proves nothing.
- Verifiers check expiry against a trustworthy clock, track used nonces, and fail closed. The library checks fields and expiry; replay state is the integrator's job.
- Users read what their wallet asks them to sign, and the wallet displays the message faithfully.
- ML-DSA-65 remains secure at its parameter level, and implementations are free of exploitable side channels in your environment.

## Out of scope

- **Consensus and protocol change.** Nothing here changes Bitcoin, Ethereum, or Solana rules, and an attestation protects no funds unless something enforces it.
- **On-chain ML-DSA verification.** v0.1 ships no Solidity contract and no Solana program. See [evm-integration.md](evm-integration.md).
- **Endpoint compromise, phishing, and social engineering.** Malware, a fake website, a malicious dependency, or a user tricked into signing the wrong message defeats any signature scheme. Today these lose far more money than cryptanalysis does.
- **Key custody, recovery, and inheritance.** No hardware wallet support, no multisig or threshold ML-DSA, no social recovery, no seed-phrase standard for these keys.
- **Side channels and fault attacks.** Timing, cache, power, and fault-injection resistance depend on the primitive implementation and hardware; this project adds no protections and makes no claims.
- **Privacy.** Public keys, fingerprints, and attestations link identities. Publishing an attestation publicly links an EVM account to an ML-DSA key, permanently. There is no anonymity here.
- **Availability and denial of service.** Large keys and signatures (1952-byte public keys, 3309-byte signatures) make spam and storage growth worse. Rate limiting, fees, and size limits are the integrator's problem.
- **Confidentiality of data.** This is signatures, not encryption of messages or transactions. It does nothing for harvest-now-decrypt-later against encrypted traffic.
- **Legal, tax, and regulatory questions**, and any chain's decision about dormant or unmigrated funds.
- **Correctness of your integration.** Nonce storage, revocation checks, upgrade authority over a smart account, and admin keys are where real systems usually fail.

## Residual risk, stated plainly

Using v0.1 means trusting unaudited encoding, attestation, keystore, and CLI code around established primitives, in formats that may change before v1.0. Use it to prototype, to measure sizes and costs on your own hardware (`npm run bench`), and to design a migration. Before real funds depend on any of this, get an independent review of the whole system — not just this library — and make sure the thing enforcing the post-quantum signature is the thing that actually controls the funds.
