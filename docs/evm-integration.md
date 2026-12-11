# EVM integration

How the hybrid attestation could be used with EVM accounts, what a registry contract would and would not prove, and where the real costs are.

> **v0.1 ships no Solidity contract.** That is deliberate: an untested contract would be irresponsible, and a contract people copy from a repository tends to end up holding money. Everything below is an interface and pseudocode for design discussion. It is not audited, not tested, and not deployable code.
>
> An attestation alone does not change Ethereum protocol rules, and it does not protect funds unless a wallet, account contract, or chain enforces it. An externally owned account (EOA) is controlled by its secp256k1 key regardless of anything recorded here.

## The pieces

1. **Attestation (off-chain, in this library).** The EVM account signs a human-readable EIP-191 message committing to the ML-DSA public key / statement hash; the ML-DSA key signs back. `verifyMigrationAttestation` recovers the EVM address and checks both signatures and expiry.
2. **Commitment registry (on-chain, not shipped).** A contract recording which ML-DSA public-key commitment belongs to which account.
3. **Verifier / validator (on-chain, not shipped).** Something that actually checks an ML-DSA signature before an account acts. This is the part that would provide security, and the part that is expensive.

Do not confuse 2 and 3. Most of the confusion in this space comes from shipping 2 and describing 3.

## A commitment registry does not verify ML-DSA on-chain

A registry stores a hash. It can check that the transaction came from the account in question, or recover an ECDSA signature with `ecrecover`, because the EVM can do those things. It **cannot** check the ML-DSA signature unless it contains an ML-DSA verifier or calls a precompile that is one.

So a registry entry proves, at most: "the holder of this EVM key, at this time, published this commitment." It does not prove the publisher controls the ML-DSA key (that is what the off-chain attestation's ML-DSA signature shows), it does not stop the EVM key from moving funds, and it does not help at all if the EVM key is later derived by an attacker who then publishes a different commitment. Rules about which entry wins, and whether entries can be replaced, are therefore security decisions, not bookkeeping.

A registry is still useful as a public, timestamped, censorship-resistant record that off-chain verifiers, co-signers, and a future validator can read. Label it as a record, never as protection.

### Interface sketch

```solidity
// PSEUDOCODE - not shipped, not tested, not audited. Do not deploy.
interface IPqCommitmentRegistry {
    struct Commitment {
        bytes32 publicKeyHash;   // SHA-256 fingerprint of the ML-DSA public key
        bytes32 attestationHash; // hash of the full off-chain attestation
        uint64  nonce;           // strictly increasing per account
        uint64  updatedAt;       // block timestamp of the last update
        bool    revoked;
    }

    event Committed(address indexed account, bytes32 publicKeyHash, uint64 nonce);
    event Revoked(address indexed account, uint64 nonce);

    function commitmentOf(address account) external view returns (Commitment memory);
    function commit(bytes32 publicKeyHash, bytes32 attestationHash, uint64 nonce) external;
    function revoke(uint64 nonce) external;
}
```

Design points the pseudocode is trying to make:

- **Store hashes, not keys.** A 1952-byte public key in contract storage is expensive and usually unnecessary; publish the full key and attestation off-chain (or in calldata / an event, if you want data availability) and keep the fingerprint in state. Verifiers hash what they were given and compare.
- **Bind to `msg.sender`.** `commit` takes no `account` parameter, so nobody can write an entry for someone else. If you need relayed or gasless commits, you need an ECDSA signature over a domain-separated message (EIP-712) with its own nonce and expiry — and you have just added a signature-verification surface that needs review.
- **Nonces strictly increase**, so an old attestation cannot be replayed to roll an account back to a previous key.
- **Decide replacement policy explicitly.** Immediate replacement is convenient and means a compromised EVM key can instantly repoint the account. A timelock with a cancellation window gives the owner time to react, at the cost of slower legitimate rotation. First-write-wins prevents repointing and also prevents recovery. There is no free choice here.
- **Revocation must be checked by whoever relies on the registry**, with a stated tolerance for stale reads. A `revoked` flag nobody reads is decoration.
- **Chain scope.** A registry on one chain says nothing about another. If the same account exists on several chains, either deploy per chain or define which chain is authoritative and how other chains learn about it. The attestation's `namespace` (for example `eip155:1`) should match the chain you record it on.

```text
// PSEUDOCODE for commit(), illustrating checks rather than Solidity
function commit(publicKeyHash, attestationHash, nonce):
    require publicKeyHash != 0
    current = commitments[msg.sender]
    require nonce > current.nonce            // no rollback, no replay
    if replacement is timelocked and current exists:
        record pending commitment, effective after delay
        emit event so the owner can be alerted and cancel
        return
    commitments[msg.sender] = { publicKeyHash, attestationHash, nonce,
                                updatedAt: block.timestamp, revoked: false }
    emit Committed(msg.sender, publicKeyHash, nonce)
    // NOTE: no ML-DSA signature was checked here. None.
```

Off-chain, a verifier that wants to trust an entry should fetch the full attestation, run `verifyMigrationAttestation`, confirm the recovered EVM address, chain, nonce, and expiry, confirm the public-key fingerprint matches the registry, and check the entry is not revoked or superseded.

## Gas and precompile realities

Measured from `@noble/post-quantum` ML-DSA-65: public key 1952 bytes, secret key 4032 bytes, signature 3309 bytes. No gas figures or timings are claimed here — they depend on the chain, the implementation, and the current fee schedule. Measure on the chain you target, and run `npm run bench` for local off-chain timings.

What you can reason about without measuring:

- **Calldata dominates before computation does.** A 3309-byte signature, plus a 1952-byte public key if you send it, is a lot of calldata compared with an ECDSA signature. On rollups, data availability costs may matter more than execution. Storing the public key once and referencing it afterwards trades storage cost for repeated calldata; which is cheaper depends on the chain and on how often the account acts.
- **Pure EVM ML-DSA verification is heavy.** ML-DSA verification involves polynomial arithmetic and hashing over large inputs. Written in Solidity or even hand-optimised EVM assembly, it is a large amount of computation and code, and code size limits are a real constraint. It is also exactly the kind of code that needs specialist review and test vectors; a subtle bug in a verifier usually means accepting invalid signatures.
- **A precompile changes everything, if your chain has one.** Check what the specific chain you target actually offers today, at which address, with what gas schedule, and whether it is live on mainnet or only proposed. Do not design against a proposal as if it were deployed, and do not assume an L2 inherits mainnet precompiles or vice versa.
- **Verification is paid for by someone, every time.** If every transaction needs an ML-DSA check, that is a permanent per-transaction cost and a denial-of-service surface: invalid signatures still cost work to reject. Think about who pays for failed verification, especially with paymasters and bundlers.
- **Cheaper intermediate designs exist**, with weaker guarantees that should be stated plainly: ML-DSA checked off-chain by a co-signer or paymaster whose ECDSA signature the account requires; ML-DSA required only for high-value or administrative actions, with limits and timelocks for the rest; batching or session keys, where one ML-DSA signature authorises a narrow, short-lived classical session key. Session keys in particular keep the expensive check rare, but the session key is a classical key with whatever authority you gave it — scope it tightly and expire it quickly.
- **Zero-knowledge wrapping** — proving off-chain that an ML-DSA signature is valid and verifying a small proof on-chain — is a legitimate research direction, not something v0.1 provides. It swaps on-chain cost for prover cost, circuit correctness, and new assumptions.

## The ERC-4337 validator path

ERC-4337 is the most plausible route to an EVM account whose signature scheme is a policy choice, because the account contract decides what a valid signature is.

```solidity
// PSEUDOCODE - interface shape only. Not shipped, not tested, not audited.
interface IPqValidator {
    // Returns true only if `signature` is a valid ML-DSA signature by the
    // account's registered key over the domain-separated statement derived
    // from `userOpHash`, chain id, account, nonce and expiry.
    function validatePqSignature(
        address account,
        bytes32 userOpHash,
        bytes calldata signature
    ) external view returns (bool);
}
```

A realistic sequence:

1. **Establish the key while ECDSA is trusted.** Create the hybrid attestation, verify it off-chain, and record the ML-DSA fingerprint in the account (or a registry the account reads).
2. **Add the validator as an additional requirement, not a replacement.** During the transition, require both the existing classical signature and the ML-DSA signature (AND). An either/or rule is only as strong as the weaker scheme. See [migration-playbooks.md](migration-playbooks.md#hybrid-transition-period).
3. **Bind the signature to the operation.** The ML-DSA statement must commit to the `userOpHash` (or an equivalent hash of the exact operation), the chain, the account, a nonce, and an expiry, with a purpose specific to this use. A signature over a vague message is a blank cheque. Note that `userOpHash` already commits to the EntryPoint and chain; be explicit about what you are relying on rather than assuming.
4. **Check the validation-phase rules.** ERC-4337 validation is restricted — bundlers enforce limits on opcodes, storage access, and gas during validation, and an account that breaks those rules may be refused or require a staked entity. A validator that reads a registry, or burns a lot of gas, has to be designed with those rules in mind and tested against real bundlers, not just a local EntryPoint.
5. **Check sizes end to end.** The signature travels in the `UserOperation`, through a bundler's RPC and mempool, into a bundle transaction. Size limits, verification gas limits, and paymaster policies can all reject an operation that is perfectly valid in principle. Test with the bundlers and paymasters your users will actually use.
6. **Handle nonces and replay in the account.** The EntryPoint's nonce prevents replay of the operation; your statement nonce is a separate concern if statements can be reused across operations or chains. Keep the replay store where the enforcement is — in the account — and see [migration-playbooks.md](migration-playbooks.md#replay-and-nonces).
7. **Plan rotation, revocation, and recovery before launch**, including what happens if the ML-DSA key is lost while AND is required. Recovery that depends solely on the ECDSA key reintroduces exactly the weakness you were removing; say so if that is the design.
8. **Decide the end state.** When, if ever, does the classical signature stop being accepted, who can make that change, and how are users warned? Upgrade authority over the account is itself a key that can be attacked.

Until on-chain ML-DSA verification is practical on your chain, the honest version of this path is a smart account with limits, timelocks, and a co-signer that checks ML-DSA off-chain — useful, and explicitly dependent on that co-signer. Describe it that way to users.
