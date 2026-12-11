// Real local measurements only — numbers depend on your machine.
import { performance } from 'node:perf_hooks';
import { encodeStatement, generateKeyPair, signBytes, verifyBytes } from '../dist/index.js';

const N = 50;
function bench(name, fn) {
  fn(); // warm up
  const times = [];
  for (let i = 0; i < N; i++) {
    const t = performance.now(); fn(); times.push(performance.now() - t);
  }
  times.sort((a, b) => a - b);
  console.log(`${name.padEnd(10)} median ${times[Math.floor(N / 2)].toFixed(2)} ms  min ${times[0].toFixed(2)} ms  max ${times[N - 1].toFixed(2)} ms  (n=${N})`);
}

const now = Math.floor(Date.now() / 1000);
const message = encodeStatement({
  purpose: 'bench', namespace: 'eip155:1', account: '0x000000000000000000000000000000000000dEaD',
  nonce: 1n, issuedAt: now, expiresAt: now + 3600, payload: new TextEncoder().encode('benchmark payload'),
});
const { publicKey, secretKey } = generateKeyPair();
const signature = signBytes(message, secretKey);

console.log(`ML-DSA-65 on ${process.platform}/${process.arch}, Node ${process.version}, ${new Date().toISOString()}`);
console.log(`sizes: public key ${publicKey.length} B, secret key ${secretKey.length} B, signature ${signature.length} B, encoded statement ${message.length} B`);
bench('keygen', () => generateKeyPair());
bench('sign', () => signBytes(message, secretKey));
bench('verify', () => verifyBytes(signature, message, publicKey));
