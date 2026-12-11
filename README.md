# Post-quantum signing for crypto accounts

[Tiếng Việt](README.vi.md)

`pq-crypto-upgrade` is a TypeScript toolkit for prototyping a post-quantum signature upgrade for crypto accounts: ML-DSA-65 keys, domain-separated signed statements, and a hybrid EVM migration attestation that links an existing EVM account to a new post-quantum key.

> Status: v0.1, unaudited, dev/testnet-oriented. It is not "quantum-proof", and it does not protect funds by itself. An attestation alone does not change Bitcoin or Ethereum protocol rules, and it does not protect funds unless a wallet, account contract, or chain enforces it. Do not use it as the only control over real funds.

## Features

- ML-DSA-65 keys and signatures (FIPS 204) via [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum): key generation, signing, verification, and a SHA-256 public-key fingerprint.
- Versioned signed statements: deterministic, length-prefixed encoding with domain separation over `purpose`, `namespace` (for example `eip155:1`), `account`, `nonce` (`bigint`), `issuedAt`, `expiresAt` (unix seconds), and payload bytes. Fields are strictly validated, so the same payload signed for one chain, account, or purpose cannot be re-interpreted as another.
- Hybrid EVM migration attestation: an existing EVM account signs a human-readable EIP-191 message committing to the ML-DSA public key / statement hash, and the ML-DSA key signs back. Verification recovers the EVM address and checks both signatures and expiry. In the library the EVM signature comes from a wallet `signMessage` callback; in the CLI it comes from your external wallet. You never paste an EVM private key into this tool.
- Encrypted keystore: Node `crypto` scrypt + AES-256-GCM. The password is read from the `PQ_CRYPTO_PASSWORD` environment variable. Private key files are written `0600` on POSIX and existing files are not overwritten by default. `--unencrypted` exists for development only.
- No hand-rolled primitives. Cryptography comes only from `@noble/post-quantum` (ML-DSA-65), `@noble/curves` (secp256k1), `@noble/hashes`, and Node's built-in `crypto` for the keystore.

## Limitations

- It does not upgrade Bitcoin, Ethereum, or Solana for you. No library can unilaterally change a chain's signature rules. See [migration playbooks](docs/migration-playbooks.md) for what each setting requires.
- It does not verify ML-DSA on-chain, and v0.1 ships no Solidity contract. Shipping an untested contract for people to copy would be irresponsible. [docs/evm-integration.md](docs/evm-integration.md) describes a registry/verifier interface and pseudocode, and explains that a commitment registry does not verify ML-DSA on-chain.
- It does not keep a replay store. The library checks statement fields and expiry; tracking which nonces have already been used is stateful and is the integrator's job.
- It is not audited, not a wallet, not a custody product, and not a substitute for a hardware wallet, backups, or your chain's own migration path.

## Key and signature sizes

Measured from `@noble/post-quantum` ML-DSA-65:

| Item | Bytes |
| --- | ---: |
| Public key | 1952 |
| Secret key | 4032 |
| Signature | 3309 |

These are much larger than ECDSA/Ed25519 keys and signatures. Budget for that in transaction size, calldata, storage, and bandwidth before designing around them.

This README claims no benchmark timings, since timings depend on your machine. Run `npm run bench` for local timings.

## Quickstart (5 minutes)

Requires Node >= 20. The package is not on npm yet. Install it from GitHub in your project:

```bash
npm install github:eddiedat111/pq-crypto-upgrade
```

npm builds the TypeScript during the install. The examples below run the installed CLI with `npx pq-crypto`.

Set a keystore password without putting it in your shell history:

```bash
read -rsp 'Keystore password: ' PQ_CRYPTO_PASSWORD; echo
export PQ_CRYPTO_PASSWORD
```

Generate a key, inspect it, sign a statement, and verify it:

```bash
npx pq-crypto keygen --out key.json --public-out key.pub.json
npx pq-crypto inspect --public key.pub.json

npx pq-crypto sign --key key.json --message "hello" \
  --namespace eip155:1 --account 0x... --nonce 1 --expires-in 3600 \
  --out signed.json

npx pq-crypto verify --signed signed.json
```

Replace `0x...` with the account the statement is about. Use `--file message.txt` instead of `--message` to sign file contents, and `--purpose` to set a purpose other than the default `"message"`. `keygen` requires `PQ_CRYPTO_PASSWORD` unless you pass `--unencrypted` (development only).

### Hybrid EVM attestation via the CLI

The CLI never asks for your EVM private key. It prints the exact human-readable message; you sign that message in your own wallet, then hand the signature back:

```bash
# 1. Create the pending attestation and print the message to sign
npx pq-crypto attestation-message --key key.json --chain-id 1 \
  --account 0x... --nonce 1 --expires-in 86400 --out pending.json

# 2. Sign the printed message in your wallet (EIP-191 signMessage), then:
npx pq-crypto attestation-complete --pending pending.json \
  --evm-signature 0x... --out attestation.json

# 3. Verify both signatures, the recovered EVM address, and expiry
npx pq-crypto attestation-verify --file attestation.json
```

Read the message before signing it, and check that the chain, account, and fingerprint are the ones you intend. This attestation is evidence of a link between two keys. It changes nothing on-chain until something enforces it.

### Work on the code

Clone the repository if you want to change the code or run the tests:

```bash
git clone https://github.com/eddiedat111/pq-crypto-upgrade
cd pq-crypto-upgrade
npm ci
npm test
```

## Library

TypeScript, ESM, Node >= 20.

```ts
import { generateKeyPair, fingerprint, signStatement, verifySignedStatement, createMigrationAttestation, verifyMigrationAttestation } from 'pq-crypto-upgrade';

const { publicKey, secretKey } = generateKeyPair();
console.log(fingerprint(publicKey)); // SHA-256 fingerprint of the public key

const now = Math.floor(Date.now() / 1000);
const signed = signStatement(
  {
    purpose: 'transfer-intent',
    namespace: 'eip155:1',
    account: '0xYourAccount',
    nonce: 1n,
    issuedAt: now,
    expiresAt: now + 3600,
    payload: new TextEncoder().encode('...'),
  },
  secretKey,
);

verifySignedStatement(signed); // boolean

// `wallet` is your own EVM wallet/signer; the library only calls signMessage
// and never sees an EVM private key.
const att = await createMigrationAttestation({
  chainId: 1n,
  account: '0x...',
  nonce: 1n,
  issuedAt: now,
  expiresAt: now + 86400,
  pqSecretKey: secretKey,
  signMessage: async (message) => wallet.signMessage(message),
});

verifyMigrationAttestation(att);
```

Replace the placeholder accounts and payload with real values. Nonces are `bigint`; `issuedAt`/`expiresAt` are unix seconds. Keep `secretKey` out of logs, version control, and error reports. Prefer the encrypted keystore over handling raw keys in application code.

Verifiers must keep the replay state themselves: reject expired statements, and record used `(namespace, account, purpose, nonce)` combinations so a valid statement cannot be replayed. See [migration playbooks](docs/migration-playbooks.md#replay-and-nonces).

## Documentation

- [Migration playbooks](docs/migration-playbooks.md): your own chain, EVM smart accounts / ERC-4337, Solana, Bitcoin limits, key rotation and revocation, replay handling, hybrid transition periods.
- [Threat model](docs/threat-model.md): Shor vs ECDSA/Ed25519, harvest-now-decrypt-later for signatures vs encryption, assumptions, out of scope.
- [EVM integration](docs/evm-integration.md): registry/verifier interface and pseudocode, why a commitment registry does not verify ML-DSA on-chain, gas and precompiles, and the ERC-4337 validator.
- [SECURITY.md](SECURITY.md): audit status and how to report a problem.
- [CONTRIBUTING.md](CONTRIBUTING.md)

## Security status

v0.1 is unaudited and dev/testnet-oriented. The underlying primitives come from the noble libraries, but this project's encoding, attestation format, keystore handling, and CLI have not had an independent review. Formats may change before v1.0; do not build an irreversible migration on v0.1 encodings without versioning your own records.

Never share a secret key, keystore password, or seed phrase in an issue, pull request, or log. See [SECURITY.md](SECURITY.md).

## Contributing

Issues, examples, tests, and documentation fixes are welcome, and you do not need an invitation. Start with [CONTRIBUTING.md](CONTRIBUTING.md), look at the [open issues](https://github.com/eddiedat111/pq-crypto-upgrade/issues), or ask in [Discussions](https://github.com/eddiedat111/pq-crypto-upgrade/discussions) if you are unsure where a change belongs. Security problems go through private reporting, as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
