import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  ML_DSA_65_LENGTHS, createMigrationAttestation, eip191Hash, encodeStatement,
  fingerprint, generateKeyPair, parseMigrationAttestation, parseSignedStatement,
  recoverEvmAddress, serializeAttestation, serializeSignedStatement, signBytes,
  signStatement, toHex, verifyBytes, verifyMigrationAttestation, verifySignedStatement,
} from '../dist/index.js';
import { decryptSecretKey, encryptSecretKey } from '../dist/keystore.js';

const now = Math.floor(Date.now() / 1000);
const stmt = (over = {}) => ({
  purpose: 'transfer-intent', namespace: 'eip155:1',
  account: '0x000000000000000000000000000000000000dEaD', nonce: 7n,
  issuedAt: now - 10, expiresAt: now + 3600,
  payload: new TextEncoder().encode('pay 1 test token'), ...over,
});

/**
 * Disposable EVM wallet generated fresh at runtime — no private key is ever
 * committed. Stands in for MetaMask/ethers/viem signMessage in tests only.
 */
function disposableWallet() {
  const { secretKey } = secp256k1.keygen();
  const pub = secp256k1.getPublicKey(secretKey, false);
  const address = `0x${toHex(keccak_256(pub.slice(1)).slice(12))}`;
  const signMessage = async (message) => {
    const recovered = secp256k1.sign(eip191Hash(message), secretKey, { prehash: false, format: 'recovered' });
    const evm = new Uint8Array(65);
    evm.set(recovered.slice(1), 0);       // r||s
    evm[64] = 27 + recovered[0];          // v
    return `0x${toHex(evm)}`;
  };
  return { address, signMessage };
}

test('ML-DSA-65 sizes are the real FIPS 204 sizes', () => {
  const { publicKey, secretKey } = generateKeyPair();
  assert.equal(publicKey.length, 1952);
  assert.equal(secretKey.length, 4032);
  assert.equal(signBytes(new Uint8Array([1, 2, 3]), secretKey).length, 3309);
  assert.deepEqual({ ...ML_DSA_65_LENGTHS }, { publicKey: 1952, secretKey: 4032, signature: 3309 });
  assert.match(fingerprint(publicKey), /^sha256:[0-9a-f]{64}$/);
});

test('sign/verify roundtrip and wrong key fails', () => {
  const a = generateKeyPair(), b = generateKeyPair();
  const signed = signStatement(stmt(), a.secretKey);
  assert.equal(verifySignedStatement(signed), true);
  assert.equal(verifyBytes(signed.signature, encodeStatement(stmt()), b.publicKey), false);
});

test('encoding is deterministic and length-prefixed (no field-boundary collisions)', () => {
  assert.deepEqual(encodeStatement(stmt()), encodeStatement(stmt()));
  // Without length prefixes, ("ab","c") and ("a","bc") could collide.
  const x = encodeStatement(stmt({ purpose: 'ab', namespace: 'c' }));
  const y = encodeStatement(stmt({ purpose: 'a', namespace: 'bc' }));
  assert.notDeepEqual(x, y);
});

test('tampering with any bound field breaks verification', () => {
  const { secretKey } = generateKeyPair();
  const signed = signStatement(stmt(), secretKey);
  const tampered = [
    { purpose: 'other' }, { namespace: 'eip155:137' }, { account: '0x000000000000000000000000000000000000beef' },
    { nonce: 8n }, { issuedAt: now - 9 }, { expiresAt: now + 7200 },
    { payload: new TextEncoder().encode('pay 999 test tokens') },
  ];
  for (const over of tampered) {
    assert.equal(verifySignedStatement({ ...signed, statement: stmt(over) }), false, JSON.stringify(Object.keys(over)));
  }
  const badSig = Uint8Array.from(signed.signature); badSig[100] ^= 1;
  assert.equal(verifySignedStatement({ ...signed, signature: badSig }), false);
});

test('expiry and not-yet-valid windows are enforced', () => {
  const { secretKey } = generateKeyPair();
  const signed = signStatement(stmt(), secretKey);
  assert.equal(verifySignedStatement(signed, { nowSeconds: now + 3600 }), false); // at expiry
  assert.equal(verifySignedStatement(signed, { nowSeconds: now + 3599 }), true);
  assert.equal(verifySignedStatement(signed, { nowSeconds: now - 11 }), false);
});

test('strict validation rejects malformed statements', () => {
  const { secretKey } = generateKeyPair();
  for (const over of [
    { nonce: -1n }, { nonce: 2n ** 64n }, { nonce: 1 }, { expiresAt: now - 10 },
    { purpose: 'Has Spaces' }, { namespace: '' }, { account: '' },
    { issuedAt: 1.5 }, { payload: 'text' }, { expiresAt: now + 11 * 365 * 24 * 3600 },
  ]) assert.throws(() => signStatement(stmt(over), secretKey), undefined, JSON.stringify(Object.keys(over)));
});

test('JSON transport roundtrip preserves verifiability', () => {
  const { secretKey } = generateKeyPair();
  const json = JSON.parse(JSON.stringify(serializeSignedStatement(signStatement(stmt(), secretKey))));
  assert.equal(verifySignedStatement(parseSignedStatement(json)), true);
  json.nonce = '8'; // replay-field tamper after transport
  assert.equal(verifySignedStatement(parseSignedStatement(json)), false);
});

test('EIP-191 recovery matches the signing wallet', async () => {
  const w = disposableWallet();
  const sig = await w.signMessage('hello pq');
  assert.equal(recoverEvmAddress('hello pq', sig), w.address);
  assert.notEqual(recoverEvmAddress('hello pq!', sig), w.address);
});

test('hybrid migration attestation: both signatures bind account, chain and PQ key', async () => {
  const w = disposableWallet();
  const pq = generateKeyPair();
  const att = await createMigrationAttestation({
    chainId: 1n, account: w.address, nonce: 1n,
    issuedAt: now - 10, expiresAt: now + 86400,
    pqSecretKey: pq.secretKey, signMessage: w.signMessage,
  });
  assert.equal(verifyMigrationAttestation(att), true);
  assert.match(att.message, /does not move funds/);
  // Transport roundtrip
  const parsed = parseMigrationAttestation(JSON.parse(JSON.stringify(serializeAttestation(att))));
  assert.equal(verifyMigrationAttestation(parsed), true);
  // Cross-chain replay, account swap, nonce swap, PQ key swap, expiry
  assert.equal(verifyMigrationAttestation({ ...att, chainId: 137n }), false);
  assert.equal(verifyMigrationAttestation({ ...att, nonce: 2n }), false);
  assert.equal(verifyMigrationAttestation({ ...att, pqPublicKey: generateKeyPair().publicKey }), false);
  assert.equal(verifyMigrationAttestation(att, { nowSeconds: now + 86400 }), false);
  const other = disposableWallet();
  assert.equal(verifyMigrationAttestation({ ...att, account: other.address }), false);
  // A different wallet signing the same message does not validate
  const forged = await createMigrationAttestation({
    chainId: 1n, account: w.address, nonce: 1n,
    issuedAt: now - 10, expiresAt: now + 86400,
    pqSecretKey: pq.secretKey, signMessage: other.signMessage,
  });
  assert.equal(verifyMigrationAttestation(forged), false);
});

test('encrypted keystore: roundtrip, wrong password and tampering fail', () => {
  const { secretKey } = generateKeyPair();
  const store = encryptSecretKey(secretKey, 'correct horse battery');
  assert.deepEqual(decryptSecretKey(store, 'correct horse battery'), secretKey);
  assert.throws(() => decryptSecretKey(store, 'wrong password here'), /wrong password/);
  const tampered = { ...store, ciphertext: Buffer.from('x'.repeat(4032)).toString('base64') };
  assert.throws(() => decryptSecretKey(tampered, 'correct horse battery'), /wrong password/);
  assert.throws(() => encryptSecretKey(secretKey, 'short'), /at least 8/);
});
