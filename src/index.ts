/**
 * pq-crypto-upgrade v0.1
 *
 * Post-quantum (ML-DSA-65) signing and hybrid EVM migration attestations.
 *
 * All cryptographic primitives come from the auditable noble libraries:
 *   - @noble/post-quantum  (ML-DSA-65, FIPS 204)
 *   - @noble/curves        (secp256k1, for EIP-191 address recovery only)
 *   - @noble/hashes        (SHA-256, Keccak-256)
 * This package hand-rolls no primitive. It only defines a versioned,
 * deterministic, length-prefixed statement encoding and the migration
 * attestation protocol around those primitives.
 *
 * WARNING: unaudited v0.1. An attestation alone does not change Bitcoin or
 * Ethereum protocol rules and does not protect funds unless the wallet or
 * chain actually enforces the post-quantum key.
 */
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const ALGORITHM = 'ML-DSA-65' as const;
export const VERSION = 1 as const;
const DOMAIN = 'pq-crypto-upgrade';
const MAX_PAYLOAD = 1024 * 1024;
const MAX_LIFETIME_SECONDS = 10 * 365 * 24 * 3600;

export const ML_DSA_65_LENGTHS = {
  publicKey: ml_dsa65.lengths.publicKey as number,
  secretKey: ml_dsa65.lengths.secretKey as number,
  signature: ml_dsa65.lengths.signature as number,
} as const;

// ---------- small byte helpers (encoding only, no cryptography) ----------

const enc = new TextEncoder();

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
/** u32 big-endian length prefix + bytes. */
function lp(bytes: Uint8Array): Uint8Array {
  const head = new Uint8Array(4);
  new DataView(head.buffer).setUint32(0, bytes.length, false);
  return concat([head, bytes]);
}
function u64(value: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, false);
  return out;
}
export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
export function fromHex(hex: string): Uint8Array {
  const h = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new TypeError('invalid hex string');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export const toBase64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
export function fromBase64(s: string): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new TypeError('invalid base64');
  return new Uint8Array(Buffer.from(s, 'base64'));
}

// ---------- validation ----------

function checkBytes(name: string, v: unknown, len?: number): asserts v is Uint8Array {
  if (!(v instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  if (len !== undefined && v.length !== len) throw new RangeError(`${name} must be ${len} bytes, got ${v.length}`);
}
function checkText(name: string, v: unknown, max: number, re?: RegExp): asserts v is string {
  if (typeof v !== 'string' || v.length === 0 || v.length > max) {
    throw new TypeError(`${name} must be a non-empty string of at most ${max} characters`);
  }
  if (re && !re.test(v)) throw new TypeError(`${name} has invalid characters: ${v}`);
}
function checkU64(name: string, v: unknown): asserts v is bigint {
  if (typeof v !== 'bigint' || v < 0n || v >= 2n ** 64n) throw new RangeError(`${name} must be a bigint in [0, 2^64)`);
}
function checkTimes(issuedAt: unknown, expiresAt: unknown): void {
  for (const [n, v] of [['issuedAt', issuedAt], ['expiresAt', expiresAt]] as const) {
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${n} must be a non-negative integer (unix seconds)`);
    }
  }
  const i = issuedAt as number, e = expiresAt as number;
  if (e <= i) throw new RangeError('expiresAt must be after issuedAt');
  if (e - i > MAX_LIFETIME_SECONDS) throw new RangeError('statement lifetime exceeds 10 years');
}
export function normalizeEvmAddress(address: string): string {
  if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new TypeError(`invalid EVM address: ${String(address)}`);
  }
  return address.toLowerCase();
}

// ---------- ML-DSA-65 keys ----------

export interface KeyPair { publicKey: Uint8Array; secretKey: Uint8Array }

export function generateKeyPair(): KeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  return { publicKey, secretKey };
}
export function publicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
  checkBytes('secretKey', secretKey, ML_DSA_65_LENGTHS.secretKey);
  return ml_dsa65.getPublicKey(secretKey);
}
/** SHA-256 fingerprint of a public key, as `sha256:<hex>`. */
export function fingerprint(publicKey: Uint8Array): string {
  checkBytes('publicKey', publicKey, ML_DSA_65_LENGTHS.publicKey);
  return `sha256:${toHex(sha256(concat([lp(enc.encode(`${DOMAIN}/fingerprint`)), lp(enc.encode(ALGORITHM)), lp(publicKey)])))}`;
}
export function signBytes(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  checkBytes('message', message);
  checkBytes('secretKey', secretKey, ML_DSA_65_LENGTHS.secretKey);
  return ml_dsa65.sign(message, secretKey);
}
export function verifyBytes(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  checkBytes('signature', signature, ML_DSA_65_LENGTHS.signature);
  checkBytes('message', message);
  checkBytes('publicKey', publicKey, ML_DSA_65_LENGTHS.publicKey);
  try { return ml_dsa65.verify(signature, message, publicKey); } catch { return false; }
}

// ---------- versioned statement encoding ----------

export interface Statement {
  /** What this signature is for, e.g. "transfer-intent". Part of domain separation. */
  purpose: string;
  /** Chain / system namespace, e.g. "eip155:1", "solana:mainnet", "my-chain:devnet". */
  namespace: string;
  /** Account the statement belongs to (address or account id). */
  account: string;
  /** Replay-protection nonce. The verifier must track used nonces; see docs. */
  nonce: bigint;
  /** Unix seconds. */
  issuedAt: number;
  /** Unix seconds; statement is invalid at and after this time. */
  expiresAt: number;
  payload: Uint8Array;
}

export function validateStatement(s: Statement): void {
  checkText('purpose', s.purpose, 64, /^[a-z0-9][a-z0-9._-]*$/);
  checkText('namespace', s.namespace, 128, /^[A-Za-z0-9][A-Za-z0-9._:-]*$/);
  checkText('account', s.account, 256);
  checkU64('nonce', s.nonce);
  checkTimes(s.issuedAt, s.expiresAt);
  checkBytes('payload', s.payload);
  if (s.payload.length > MAX_PAYLOAD) throw new RangeError(`payload exceeds ${MAX_PAYLOAD} bytes`);
}

/**
 * Deterministic binary encoding — no JSON canonicalization.
 * Layout: lp(domain) | version u8 | lp(algorithm) | lp(purpose) |
 * lp(namespace) | lp(account) | nonce u64be | issuedAt u64be |
 * expiresAt u64be | lp(payload).  lp(x) = u32be length + bytes.
 */
export function encodeStatement(s: Statement): Uint8Array {
  validateStatement(s);
  return concat([
    lp(enc.encode(DOMAIN)),
    new Uint8Array([VERSION]),
    lp(enc.encode(ALGORITHM)),
    lp(enc.encode(s.purpose)),
    lp(enc.encode(s.namespace)),
    lp(enc.encode(s.account)),
    u64(s.nonce),
    u64(BigInt(s.issuedAt)),
    u64(BigInt(s.expiresAt)),
    lp(s.payload),
  ]);
}

export interface SignedStatement {
  version: typeof VERSION;
  algorithm: typeof ALGORITHM;
  statement: Statement;
  publicKey: Uint8Array;
  signature: Uint8Array;
}

export function signStatement(statement: Statement, secretKey: Uint8Array): SignedStatement {
  checkBytes('secretKey', secretKey, ML_DSA_65_LENGTHS.secretKey);
  const encoded = encodeStatement(statement);
  return {
    version: VERSION, algorithm: ALGORITHM, statement,
    publicKey: ml_dsa65.getPublicKey(secretKey),
    signature: ml_dsa65.sign(encoded, secretKey),
  };
}

export interface VerifyOptions {
  /** Unix seconds; defaults to now. */
  nowSeconds?: number;
  clockSkewSeconds?: number;
}
function timeValid(issuedAt: number, expiresAt: number, opts: VerifyOptions): boolean {
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 0;
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(skew) || skew < 0) throw new RangeError('invalid verify time options');
  return now + skew >= issuedAt && now - skew < expiresAt;
}

/**
 * Checks encoding validity, ML-DSA signature, and the issued/expiry window.
 * It does NOT know whether the nonce was already used — a stateful replay
 * store is the integrator's job (see docs/migration-playbooks.md).
 */
export function verifySignedStatement(signed: SignedStatement, opts: VerifyOptions = {}): boolean {
  if (signed.version !== VERSION || signed.algorithm !== ALGORITHM) return false;
  let encoded: Uint8Array;
  try { encoded = encodeStatement(signed.statement); } catch { return false; }
  if (!timeValid(signed.statement.issuedAt, signed.statement.expiresAt, opts)) return false;
  try { return verifyBytes(signed.signature, encoded, signed.publicKey); } catch { return false; }
}

// ---------- JSON serialization (transport only; signing uses binary encoding) ----------

type Json = Record<string, unknown>;
function reqString(o: Json, k: string): string {
  if (typeof o[k] !== 'string') throw new TypeError(`field "${k}" must be a string`);
  return o[k] as string;
}
function reqNumber(o: Json, k: string): number {
  if (typeof o[k] !== 'number') throw new TypeError(`field "${k}" must be a number`);
  return o[k] as number;
}
function reqBigInt(o: Json, k: string): bigint {
  const s = reqString(o, k);
  if (!/^(0|[1-9][0-9]*)$/.test(s)) throw new TypeError(`field "${k}" must be a decimal integer string`);
  return BigInt(s);
}
function asObject(v: unknown, what: string): Json {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new TypeError(`${what} must be a JSON object`);
  return v as Json;
}

export function serializeSignedStatement(s: SignedStatement): Json {
  return {
    format: 'pq-crypto-upgrade-signed-statement', version: s.version, algorithm: s.algorithm,
    purpose: s.statement.purpose, namespace: s.statement.namespace, account: s.statement.account,
    nonce: s.statement.nonce.toString(), issuedAt: s.statement.issuedAt, expiresAt: s.statement.expiresAt,
    payload: toBase64(s.statement.payload), publicKey: toBase64(s.publicKey),
    fingerprint: fingerprint(s.publicKey), signature: toBase64(s.signature),
  };
}
export function parseSignedStatement(v: unknown): SignedStatement {
  const o = asObject(v, 'signed statement');
  if (o.version !== VERSION || o.algorithm !== ALGORITHM) throw new TypeError('unsupported version or algorithm');
  const statement: Statement = {
    purpose: reqString(o, 'purpose'), namespace: reqString(o, 'namespace'), account: reqString(o, 'account'),
    nonce: reqBigInt(o, 'nonce'), issuedAt: reqNumber(o, 'issuedAt'), expiresAt: reqNumber(o, 'expiresAt'),
    payload: fromBase64(reqString(o, 'payload')),
  };
  validateStatement(statement);
  const publicKey = fromBase64(reqString(o, 'publicKey'));
  const signature = fromBase64(reqString(o, 'signature'));
  checkBytes('publicKey', publicKey, ML_DSA_65_LENGTHS.publicKey);
  checkBytes('signature', signature, ML_DSA_65_LENGTHS.signature);
  return { version: VERSION, algorithm: ALGORITHM, statement, publicKey, signature };
}

// ---------- EIP-191 (recovery only; signing stays in the user's wallet) ----------

export function eip191Hash(message: string): Uint8Array {
  const bytes = enc.encode(message);
  return keccak_256(concat([enc.encode(`\x19Ethereum Signed Message:\n${bytes.length}`), bytes]));
}
/** Recover the lowercase EVM address from a 65-byte r||s||v EIP-191 signature. */
export function recoverEvmAddress(message: string, signature: Uint8Array | string): string {
  const sig = typeof signature === 'string' ? fromHex(signature) : signature;
  checkBytes('evmSignature', sig, 65);
  const v = sig[64] as number;
  const recovery = v === 27 || v === 0 ? 0 : v === 28 || v === 1 ? 1 : -1;
  if (recovery < 0) throw new RangeError(`invalid EVM signature v byte: ${v}`);
  // noble's "recovered" format is recovery||r||s; EVM is r||s||v.
  const parsed = secp256k1.Signature.fromBytes(concat([new Uint8Array([recovery]), sig.slice(0, 64)]), 'recovered');
  if (parsed.hasHighS()) throw new RangeError('high-S (malleable) EVM signature rejected');
  const pub = parsed.recoverPublicKey(eip191Hash(message)).toBytes(false);
  return `0x${toHex(keccak_256(pub.slice(1)).slice(12))}`;
}

// ---------- hybrid EVM migration attestation ----------

export interface AttestationParams {
  chainId: bigint;
  account: string;
  nonce: bigint;
  issuedAt: number;
  expiresAt: number;
}
export interface PreparedAttestation extends AttestationParams {
  version: typeof VERSION;
  algorithm: typeof ALGORITHM;
  pqPublicKey: Uint8Array;
  pqSignature: Uint8Array;
  /** Exact human-readable message the EVM wallet must sign (EIP-191). */
  message: string;
}
export interface MigrationAttestation extends PreparedAttestation {
  /** 65-byte r||s||v signature produced by the user's own wallet. */
  evmSignature: Uint8Array;
}

function attestationStatement(p: AttestationParams, pqPublicKey: Uint8Array): Statement {
  checkU64('chainId', p.chainId);
  if (p.chainId === 0n) throw new RangeError('chainId must be positive');
  return {
    purpose: 'migration-attestation',
    namespace: `eip155:${p.chainId.toString()}`,
    account: normalizeEvmAddress(p.account),
    nonce: p.nonce, issuedAt: p.issuedAt, expiresAt: p.expiresAt,
    payload: concat([lp(enc.encode(ALGORITHM)), lp(pqPublicKey)]),
  };
}
export function attestationMessage(p: AttestationParams, pqPublicKey: Uint8Array): string {
  const stmt = attestationStatement(p, pqPublicKey);
  const hash = toHex(sha256(encodeStatement(stmt)));
  return [
    'pq-crypto-upgrade migration attestation v1',
    '',
    `Chain ID: ${p.chainId.toString()}`,
    `Account: ${stmt.account}`,
    `New post-quantum key: ML-DSA-65 ${fingerprint(pqPublicKey)}`,
    `Nonce: ${p.nonce.toString()}`,
    `Issued at (unix): ${p.issuedAt}`,
    `Expires at (unix): ${p.expiresAt}`,
    `Statement hash (SHA-256): 0x${hash}`,
    '',
    'Signing this only states that the account above commits to the',
    'post-quantum key above. It does not move funds, approve spending,',
    'or change any chain protocol rules.',
  ].join('\n');
}

/** Step 1: ML-DSA key signs back; returns the exact message for the EVM wallet. */
export function prepareMigrationAttestation(p: AttestationParams, pqSecretKey: Uint8Array): PreparedAttestation {
  checkBytes('pqSecretKey', pqSecretKey, ML_DSA_65_LENGTHS.secretKey);
  const pqPublicKey = ml_dsa65.getPublicKey(pqSecretKey);
  const stmt = attestationStatement(p, pqPublicKey);
  return {
    version: VERSION, algorithm: ALGORITHM,
    chainId: p.chainId, account: stmt.account, nonce: p.nonce,
    issuedAt: p.issuedAt, expiresAt: p.expiresAt,
    pqPublicKey, pqSignature: ml_dsa65.sign(encodeStatement(stmt), pqSecretKey),
    message: attestationMessage(p, pqPublicKey),
  };
}
export function completeMigrationAttestation(prepared: PreparedAttestation, evmSignature: Uint8Array | string): MigrationAttestation {
  const sig = typeof evmSignature === 'string' ? fromHex(evmSignature) : evmSignature;
  checkBytes('evmSignature', sig, 65);
  return { ...prepared, evmSignature: sig };
}

/**
 * One-call version. `signMessage` is your wallet's own signing function
 * (ethers/viem/MetaMask style) — this library never sees an EVM private key.
 */
export async function createMigrationAttestation(
  p: AttestationParams & { pqSecretKey: Uint8Array; signMessage: (message: string) => Promise<string | Uint8Array> },
): Promise<MigrationAttestation> {
  const prepared = prepareMigrationAttestation(p, p.pqSecretKey);
  return completeMigrationAttestation(prepared, await p.signMessage(prepared.message));
}

export function verifyMigrationAttestation(a: MigrationAttestation, opts: VerifyOptions = {}): boolean {
  try {
    if (a.version !== VERSION || a.algorithm !== ALGORITHM) return false;
    const stmt = attestationStatement(a, a.pqPublicKey);
    if (stmt.account !== a.account) return false;
    if (a.message !== attestationMessage(a, a.pqPublicKey)) return false;
    if (!timeValid(a.issuedAt, a.expiresAt, opts)) return false;
    if (!verifyBytes(a.pqSignature, encodeStatement(stmt), a.pqPublicKey)) return false;
    return recoverEvmAddress(a.message, a.evmSignature) === a.account;
  } catch { return false; }
}

export function serializeAttestation(a: PreparedAttestation | MigrationAttestation): Json {
  const out: Json = {
    format: 'pq-crypto-upgrade-migration-attestation', version: a.version, algorithm: a.algorithm,
    chainId: a.chainId.toString(), account: a.account, nonce: a.nonce.toString(),
    issuedAt: a.issuedAt, expiresAt: a.expiresAt, pqPublicKey: toBase64(a.pqPublicKey),
    fingerprint: fingerprint(a.pqPublicKey), pqSignature: toBase64(a.pqSignature), message: a.message,
  };
  if ('evmSignature' in a && a.evmSignature) out.evmSignature = `0x${toHex(a.evmSignature)}`;
  return out;
}
export function parsePreparedAttestation(v: unknown): PreparedAttestation {
  const o = asObject(v, 'attestation');
  if (o.version !== VERSION || o.algorithm !== ALGORITHM) throw new TypeError('unsupported version or algorithm');
  const p: PreparedAttestation = {
    version: VERSION, algorithm: ALGORITHM,
    chainId: reqBigInt(o, 'chainId'), account: normalizeEvmAddress(reqString(o, 'account')),
    nonce: reqBigInt(o, 'nonce'), issuedAt: reqNumber(o, 'issuedAt'), expiresAt: reqNumber(o, 'expiresAt'),
    pqPublicKey: fromBase64(reqString(o, 'pqPublicKey')), pqSignature: fromBase64(reqString(o, 'pqSignature')),
    message: reqString(o, 'message'),
  };
  checkBytes('pqPublicKey', p.pqPublicKey, ML_DSA_65_LENGTHS.publicKey);
  checkBytes('pqSignature', p.pqSignature, ML_DSA_65_LENGTHS.signature);
  validateStatement(attestationStatement(p, p.pqPublicKey));
  return p;
}
export function parseMigrationAttestation(v: unknown): MigrationAttestation {
  const o = asObject(v, 'attestation');
  return completeMigrationAttestation(parsePreparedAttestation(o), reqString(o, 'evmSignature'));
}
