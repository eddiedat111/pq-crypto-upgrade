/**
 * Encrypted key file: scrypt (Node crypto) + AES-256-GCM.
 * Unaudited v0.1 — see SECURITY.md. Passwords are never stored or logged.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { fromBase64, toBase64 } from './index.js';

const AAD = Buffer.from('pq-crypto-upgrade keystore v1', 'utf8');
const PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;

export interface EncryptedKeystore {
  kdf: 'scrypt';
  kdfParams: { N: number; r: number; p: number; salt: string };
  cipher: 'aes-256-gcm';
  iv: string;
  authTag: string;
  ciphertext: string;
}

function derive(password: string, salt: Uint8Array, N: number, r: number, p: number): Buffer {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('password must be at least 8 characters (set PQ_CRYPTO_PASSWORD)');
  }
  // Reject absurd parameters from a hostile key file before allocating.
  if (!Number.isSafeInteger(N) || N < 16384 || N > 1048576 || (N & (N - 1)) !== 0 ||
      !Number.isSafeInteger(r) || r < 1 || r > 32 || !Number.isSafeInteger(p) || p < 1 || p > 16) {
    throw new Error('invalid scrypt parameters in key file');
  }
  return scryptSync(password, salt, 32, { N, r, p, maxmem: 1024 * 1024 * 1024 });
}

export function encryptSecretKey(secretKey: Uint8Array, password: string): EncryptedKeystore {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = derive(password, salt, PARAMS.N, PARAMS.r, PARAMS.p);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(AAD);
    const ciphertext = Buffer.concat([cipher.update(secretKey), cipher.final()]);
    return {
      kdf: 'scrypt',
      kdfParams: { N: PARAMS.N, r: PARAMS.r, p: PARAMS.p, salt: toBase64(salt) },
      cipher: 'aes-256-gcm', iv: toBase64(iv),
      authTag: toBase64(cipher.getAuthTag()), ciphertext: toBase64(ciphertext),
    };
  } finally { key.fill(0); }
}

export function decryptSecretKey(store: EncryptedKeystore, password: string): Uint8Array {
  if (store?.kdf !== 'scrypt' || store?.cipher !== 'aes-256-gcm') throw new Error('unsupported keystore format');
  const { N, r, p, salt } = store.kdfParams;
  const key = derive(password, fromBase64(salt), N, r, p);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, fromBase64(store.iv));
    decipher.setAAD(AAD);
    decipher.setAuthTag(Buffer.from(fromBase64(store.authTag)));
    return new Uint8Array(Buffer.concat([decipher.update(fromBase64(store.ciphertext)), decipher.final()]));
  } catch {
    throw new Error('could not decrypt key file (wrong password or corrupted file)');
  } finally { key.fill(0); }
}
