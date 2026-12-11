import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { eip191Hash, toHex } from '../dist/index.js';

const CLI = new URL('../dist/cli.js', import.meta.url).pathname;
const env = { ...process.env, PQ_CRYPTO_PASSWORD: 'test-only-password' };
function run(cwd, args, opts = {}) {
  return execFileSync(process.execPath, [CLI, ...args], { cwd, env, encoding: 'utf8', ...opts });
}

test('CLI end to end: keygen, inspect, sign, verify, attestation', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-crypto-test-'));
  const out = run(dir, ['keygen', '--out', 'key.json', '--public-out', 'key.pub.json']);
  assert.match(out, /ML-DSA-65/);
  if (process.platform !== 'win32') assert.equal(statSync(join(dir, 'key.json')).mode & 0o777, 0o600);
  // Encrypted at rest, no secret in the public file
  assert.equal(JSON.parse(readFileSync(join(dir, 'key.json'), 'utf8')).encrypted, true);
  assert.equal(readFileSync(join(dir, 'key.pub.json'), 'utf8').includes('secretKey'), false);
  // Refuses overwrite
  assert.throws(() => run(dir, ['keygen', '--out', 'key.json', '--public-out', 'k2.json'], { stdio: 'pipe' }));

  assert.match(run(dir, ['inspect', '--public', 'key.pub.json']), /1952 bytes/);

  writeFileSync(join(dir, 'msg.txt'), 'upgrade me');
  run(dir, ['sign', '--key', 'key.json', '--file', 'msg.txt', '--namespace', 'eip155:1',
    '--account', '0x000000000000000000000000000000000000dEaD', '--nonce', '3', '--out', 'signed.json']);
  assert.match(run(dir, ['verify', '--signed', 'signed.json']), /^VALID/);
  // Tampered file must fail with exit code 1
  const signed = JSON.parse(readFileSync(join(dir, 'signed.json'), 'utf8'));
  signed.nonce = '4';
  writeFileSync(join(dir, 'tampered.json'), JSON.stringify(signed));
  assert.throws(() => run(dir, ['verify', '--signed', 'tampered.json'], { stdio: 'pipe' }));

  // Attestation with a disposable runtime wallet (never a real key)
  const { secretKey } = secp256k1.keygen();
  const pub = secp256k1.getPublicKey(secretKey, false);
  const address = `0x${toHex(keccak_256(pub.slice(1)).slice(12))}`;
  const printed = run(dir, ['attestation-message', '--key', 'key.json', '--chain-id', '1',
    '--account', address, '--nonce', '1', '--out', 'pending.json']);
  assert.match(printed, /Do not paste your private key/);
  const { message } = JSON.parse(readFileSync(join(dir, 'pending.json'), 'utf8'));
  const rec = secp256k1.sign(eip191Hash(message), secretKey, { prehash: false, format: 'recovered' });
  const evm = new Uint8Array(65); evm.set(rec.slice(1), 0); evm[64] = 27 + rec[0];
  run(dir, ['attestation-complete', '--pending', 'pending.json',
    '--evm-signature', `0x${toHex(evm)}`, '--out', 'attestation.json']);
  assert.match(run(dir, ['attestation-verify', '--file', 'attestation.json']), /^VALID/);
});

test('CLI help states the limits plainly', () => {
  const out = execFileSync(process.execPath, [CLI, '--help'], { encoding: 'utf8' });
  assert.match(out, /unaudited/);
  assert.match(out, /Never paste an EVM private key/);
});
