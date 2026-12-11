# Migration playbooks

What a post-quantum signature migration actually takes depends almost entirely on who controls the verification rules. This library gives you ML-DSA-65 keys, domain-separated signed statements, and a hybrid EVM attestation. It does not change any chain's rules.

> An attestation alone does not change Bitcoin or Ethereum protocol rules, and it does not protect funds unless a wallet, account contract, or chain enforces it. v0.1 is unaudited and dev/testnet-oriented.

Sizes to plan around, measured from `@noble/post-quantum` ML-DSA-65: public key 1952 bytes, secret key 4032 bytes, signature 3309 bytes. Run `npm run bench` for local timings; no timings are claimed here.

Common to every playbook:

1. Generate the ML-DSA key in an environment you trust, store it encrypted, and back it up before anything depends on it.
2. Bind the new key to the old identity while the old signature scheme is still trusted. A binding made after the old scheme is broken proves nothing, because an attacker can make one too.
3. Decide the transition rule (see [hybrid transition period](#hybrid-transition-period)), the rotation and revocation path, and who tracks nonces — before launch, not after.
4. Test recovery. A migration that cannot survive a lost key, a lost password, or a buggy client is a way to lose funds without any quantum computer.

## (a) Your own chain

The only setting where you can do this cleanly, because you control consensus and transaction formats.

- **Add a new transaction/account type** rather than overloading the old one. Version it explicitly so old clients reject what they do not understand instead of misreading it.
- **Derive addresses from a hash of the public key** and carry the full 1952-byte public key only when a verifier first needs it (for example in the first transaction from an account, then cached in state). Sending it every time wastes bandwidth and storage.
- **Verify ML-DSA in the node**, using an established implementation. Do not write your own.
- **Re-price transactions.** A 3309-byte signature changes block size, propagation, storage growth, and denial-of-service economics. Fees and block limits that assumed small ECDSA/Ed25519 signatures will be wrong. Measure verification cost on your own hardware and set limits from that, not from a blog post.
- **Domain-separate everything**: chain ID / genesis hash, transaction type, account, nonce, and expiry inside the signed bytes. The statement format in this library (`purpose`, `namespace`, `account`, `nonce`, `issuedAt`, `expiresAt`, payload) is a reasonable shape to copy, but design your consensus encoding deliberately and freeze it with test vectors.
- **Plan the sunset.** Decide in advance whether classical signatures stay valid forever, become valid only for migration transactions, or stop being valid at a height. Each choice strands a different group of users; announce it early and give a long window.
- **Keep a migration transaction** that moves an old account to a new key with both signatures, and make it cheap or free. People do not migrate if it is expensive or confusing.

## (b) EVM smart account / ERC-4337 validator

You cannot change what an externally owned account (EOA) is: an EOA is controlled by a secp256k1 key, and no attestation changes that. What you can control is a **contract account's** validation logic.

- Use the hybrid attestation to establish, while ECDSA is still trusted, which ML-DSA public key belongs to which account. Verify it off-chain and record the commitment.
- Put funds in a smart account whose validator can be upgraded or extended, so the signature scheme is a policy decision rather than a protocol fact.
- The hard part is on-chain ML-DSA verification: gas cost, contract size, and whether your chain offers a suitable precompile. v0.1 ships no Solidity contract, and a commitment registry does **not** verify ML-DSA on-chain. See [evm-integration.md](evm-integration.md) for the interface, the gas and precompile realities, and the ERC-4337 validator path.
- With ERC-4337, the signature travels in the `UserOperation`, so check bundler and mempool limits on operation size and verification gas, and the validation rules your EntryPoint and bundler enforce (for example restrictions on opcodes and storage access during validation). A validator that works in a unit test can still be rejected by bundlers.
- Consider intermediate steps that are useful even before on-chain ML-DSA is practical: an ML-DSA co-signature checked by your own backend, paymaster, or co-signer service; spending limits and timelocks in the account; a recovery path that does not depend on a single ECDSA key. Be honest with users about which of these are enforced on-chain and which are enforced by a service they have to trust.
- L2s differ. Precompiles, gas schedules, calldata pricing, and bundler policies are per-chain, so a design that fits one rollup may not fit another or mainnet.

## (c) Solana

Solana accounts are Ed25519 keys, and transaction signatures are checked by the runtime. A program cannot change that: the fee payer and any required signers still need valid Ed25519 signatures.

- What a **program** can do is require an additional ML-DSA signature for its own instructions — a vault program, for example, that will not move funds unless the instruction also carries a valid ML-DSA signature over a domain-separated statement. That protects funds held by that program, not SOL in a plain wallet.
- **Size is the first wall.** A 3309-byte signature plus a 1952-byte public key does not fit comfortably in a single Solana transaction under current transaction size limits. Expect to store the public key (or its hash) in a program account ahead of time, and to split or stage signature data across instructions or accounts, with all the cleanup and rent handling that implies.
- **Compute is the second wall.** ML-DSA verification inside a program has to fit the compute budget, and you would be relying on a program-level implementation rather than a runtime precompile. That implementation needs its own review; do not port cryptography casually.
- Use a namespace that identifies the cluster and program (not an EVM `eip155:` value), and bind the statement to the specific account, instruction, nonce, and expiry. Solana's own recent-blockhash and durable-nonce mechanisms do not stop replay of your statement inside a different transaction — your program must track used nonces in its own state.
- Realistic v0.1 use: off-chain attestation and co-signing for a service or multisig process, and prototyping the program-level design on devnet. Not a claim that a Solana wallet is now post-quantum.

## (d) Bitcoin limits

Be blunt with users here: **you cannot unilaterally upgrade Bitcoin.** No library, attestation, or registry changes what Bitcoin nodes accept as a valid spend.

- Spending rules are consensus rules. A post-quantum signature scheme on Bitcoin needs a consensus change — realistically a soft fork defining a new output type — plus wallet, node, and hardware support. Until that exists and activates, there is nowhere to migrate to.
- **Hashed addresses help, partially.** Where only a hash of the public key is on-chain, an attacker does not have the public key to attack until it is revealed, typically when you spend. That is a real but limited mitigation: it does not help coins whose public keys are already exposed (early pay-to-public-key outputs, reused addresses, and output types that put a key on-chain), and the key is exposed at spend time, so the question becomes whether an attacker can derive it and get a competing transaction confirmed first.
- **Address reuse is the avoidable mistake.** Reuse exposes the public key while funds remain. Fresh addresses, and moving coins off exposed keys, are the practical steps available today.
- An attestation linking a Bitcoin address to an ML-DSA key is at most a public record of intent. Nodes will not enforce it, miners are not bound by it, and it does not stop anyone who can produce a valid classical signature. It may be useful evidence in a future migration process if one is ever defined — that is speculation, not protection, and should never be sold as protection.
- Watch the actual proposals and client releases rather than marketing. If and when a post-quantum output type activates, migration will mean moving coins with a classical signature while that is still safe, so the timing problem is the same as everywhere else: migrate before the old scheme is broken, not after.

## Hybrid transition period

Hybrid means a classical and a post-quantum signature are both involved. Which rule you pick matters more than the label:

- **Both required (AND).** Secure as long as at least one scheme holds, which is the point of a transition. Costs: bigger transactions, two keys to lose, and a lost key of either kind can lock the account unless recovery is designed in.
- **Either accepted (OR).** Convenient, and only as strong as the weaker scheme. If ECDSA falls, an OR account falls with it. OR is a compatibility step, not a security upgrade, and should be labelled that way.
- **Classical for migration only.** The old key can move the account to a new key, or move funds once, but cannot do ordinary operations. Useful near a sunset, but the migration path itself is still a classical-signature target.

Write the rule down, put an end date or trigger on the transition, and decide what happens to accounts that never migrate. Indefinite hybrid usually means the weaker path stays open forever.

Also decide what the attestation is worth during the transition: who checks it, where the record lives, how a user disputes a wrong record, and what happens if two conflicting attestations exist for one account. First-seen, latest-nonce, and timelocked-with-challenge are all defensible; silence is not.

## Key rotation and revocation

- **Rotate with both keys.** A rotation statement should name the account, the old public-key fingerprint, the new public key, a nonce higher than any previous one, and an expiry — signed by the old ML-DSA key and countersigned by the new one, so you know the new key exists and is controlled. Use a distinct `purpose` (for example `key-rotation`) so a rotation can never be replayed as something else.
- **Pre-commit a recovery path.** If rotation requires the old key and the old key is lost, there is no rotation. Options include a recovery key committed in advance, a guardian or multisig set, or a timelocked recovery that the current key can cancel. Each adds trust assumptions; state them.
- **Revocation needs a place to live.** A revocation nobody checks does nothing. Verifiers need an authoritative, available source (contract state, program account, or a service they already trust), a rule for how stale that data may be, and fail-closed behaviour when it cannot be reached.
- **Timelocks cut both ways.** A delay on rotation gives a real owner time to cancel an attacker's rotation, and also delays a real owner who is racing an attacker. Pick deliberately, and alert the user through a channel that does not depend on the compromised key.
- **Compromise is not expiry.** Short statement expiries limit the value of a leaked statement, not of a leaked key. If a secret key may be exposed, rotate and revoke; do not wait for statements to expire.
- **Backups are keys too.** Encrypted keystores, backups, and CI secrets need the same care as the live key, and rotating a key means updating all of them.

## Replay and nonces

The library checks statement fields and expiry. **Stateful replay protection is the integrator's job**, because only the verifier knows what it has already accepted.

- Record used `(namespace, account, purpose, nonce)` combinations, and reject a repeat. Do this atomically with the action the statement authorises — checking and then acting in two steps is a race.
- Or require strictly increasing nonces per `(namespace, account, purpose)` and store the highest accepted. Simpler and smaller, but it serialises the user and a stuck nonce blocks later ones.
- Keep nonces scoped. A nonce used for one purpose, account, or chain must not consume or validate a nonce in another; that is what the domain separation is for, and your store should mirror it.
- Check expiry against a clock you trust, allow a small and explicit skew, and reject statements issued implausibly far in the future. Short expiries reduce the replay window if your store is lost.
- Decide how long replay records are kept. They must outlive the longest statement expiry you accept, plus skew. Pruning earlier reopens replay.
- Restores and replicas count. A database restored from an old backup, or a second verifier with its own store, will happily accept statements the first one already used. Share the store or partition accounts.
- Nonces are `bigint` in this library. If you persist them in JSON or a database column that cannot hold them exactly, store them as strings — a nonce that loses precision is a replay bug.
