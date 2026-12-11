#!/usr/bin/env node
/**
 * pq-crypto — easy CLI for pq-crypto-upgrade.
 * Never asks for an EVM private key: attestations are signed in your own wallet.
 */
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  ALGORITHM, completeMigrationAttestation, fingerprint, fromBase64, generateKeyPair,
  parseMigrationAttestation, parsePreparedAttestation, parseSignedStatement,
  prepareMigrationAttestation, publicKeyFromSecret, serializeAttestation,
  serializeSignedStatement, signStatement, toBase64, verifyMigrationAttestation,
  verifySignedStatement,
} from './index.js';
import { decryptSecretKey, encryptSecretKey } from './keystore.js';

const HELP = `pq-crypto — post-quantum (ML-DSA-65) upgrade toolkit, v0.1 (unaudited)

Usage:
  pq-crypto keygen --out key.json --public-out key.pub.json [--unencrypted] [--force]
  pq-crypto inspect --public key.pub.json
  pq-crypto sign --key key.json (--message "text" | --file file.txt)
                 --namespace eip155:1 --account 0x... [--nonce 1]
                 [--purpose message] [--expires-in 3600] --out signed.json
  pq-crypto verify --signed signed.json
  pq-crypto attestation-message --key key.json --chain-id 1 --account 0x...
                 [--nonce 1] [--expires-in 86400] --out pending.json
  pq-crypto attestation-complete --pending pending.json --evm-signature 0x... --out attestation.json
  pq-crypto attestation-verify --file attestation.json

Password: set the PQ_CRYPTO_PASSWORD environment variable (never pass it as
an argument — arguments are visible in process lists and shell history).

WARNING: unaudited v0.1. An attestation does not move funds or change any
chain's protocol rules; it only helps if a wallet/chain enforces the new key.
Never paste an EVM private key or seed phrase into this tool. It never needs one.`;

type Args = Map<string, string | true>;
function parseArgs(argv: string[]): Args {
  const args: Args = new Map();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (!a.startsWith('--')) throw new Error(`unexpected argument: ${a}`);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) { args.set(a.slice(2), next); i++; }
    else args.set(a.slice(2), true);
  }
  return args;
}
function req(args: Args, name: string): string {
  const v = args.get(name);
  if (typeof v !== 'string') throw new Error(`missing required --${name}`);
  return v;
}
function opt(args: Args, name: string, fallback: string): string {
  const v = args.get(name);
  return typeof v === 'string' ? v : fallback;
}
function bigArg(args: Args, name: string, fallback: string): bigint {
  const s = opt(args, name, fallback);
  if (!/^(0|[1-9][0-9]*)$/.test(s)) throw new Error(`--${name} must be a non-negative integer`);
  return BigInt(s);
}
function intArg(args: Args, name: string, fallback: string): number {
  const n = Number(opt(args, name, fallback));
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error(`--${name} must be a positive integer`);
  return n;
}
function writeJson(path: string, obj: unknown, force: boolean, privateFile = false): void {
  if (existsSync(path) && !force) throw new Error(`refusing to overwrite ${path} (use --force if you really mean it)`);
  writeFileSync(path, `${JSON.stringify(obj, null, 2)}\n`, { mode: privateFile ? 0o600 : 0o644, flag: force ? 'w' : 'wx' });
  if (privateFile && process.platform !== 'win32') chmodSync(path, 0o600);
}
const readJson = (path: string): Record<string, unknown> => JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
const nowSeconds = (): number => Math.floor(Date.now() / 1000);

function loadSecretKey(path: string): Uint8Array {
  const o = readJson(path);
  if (o.format !== 'pq-crypto-upgrade-key' || o.algorithm !== ALGORITHM) throw new Error('not a pq-crypto-upgrade key file');
  if (o.encrypted === true) {
    const password = process.env.PQ_CRYPTO_PASSWORD;
    if (!password) throw new Error('key is encrypted: set the PQ_CRYPTO_PASSWORD environment variable');
    return decryptSecretKey(o.keystore as never, password);
  }
  console.error('WARNING: this key file is UNENCRYPTED. Dev/testnet only.');
  return fromBase64(o.secretKey as string);
}

function main(): number {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') { console.log(HELP); return 0; }
  const args = parseArgs(rest);
  const force = args.get('force') === true;

  switch (cmd) {
    case 'keygen': {
      const out = req(args, 'out');
      const publicOut = opt(args, 'public-out', `${out}.pub.json`);
      const { publicKey, secretKey } = generateKeyPair();
      const base = { format: 'pq-crypto-upgrade-key', version: 1, algorithm: ALGORITHM, publicKey: toBase64(publicKey), fingerprint: fingerprint(publicKey) };
      if (args.get('unencrypted') === true) {
        console.error('WARNING: writing an UNENCRYPTED secret key. Anyone with this file owns the key. Dev/testnet only.');
        writeJson(out, { ...base, encrypted: false, secretKey: toBase64(secretKey) }, force, true);
      } else {
        const password = process.env.PQ_CRYPTO_PASSWORD;
        if (!password) throw new Error('set PQ_CRYPTO_PASSWORD first, or pass --unencrypted for a dev-only key');
        writeJson(out, { ...base, encrypted: true, keystore: encryptSecretKey(secretKey, password) }, force, true);
      }
      writeJson(publicOut, { format: 'pq-crypto-upgrade-public-key', version: 1, algorithm: ALGORITHM, publicKey: toBase64(publicKey), fingerprint: fingerprint(publicKey) }, force);
      console.log(`Created ML-DSA-65 key\n  secret: ${out} (keep private, back it up)\n  public: ${publicOut}\n  fingerprint: ${fingerprint(publicKey)}`);
      return 0;
    }
    case 'inspect': {
      const o = readJson(req(args, 'public'));
      const publicKey = fromBase64(o.publicKey as string);
      console.log(`algorithm: ${String(o.algorithm)}\npublic key: ${publicKey.length} bytes\nfingerprint: ${fingerprint(publicKey)}`);
      return 0;
    }
    case 'sign': {
      const secretKey = loadSecretKey(req(args, 'key'));
      const hasMessage = typeof args.get('message') === 'string';
      const hasFile = typeof args.get('file') === 'string';
      if (hasMessage === hasFile) throw new Error('give exactly one of --message or --file');
      const payload = hasMessage ? new TextEncoder().encode(req(args, 'message')) : new Uint8Array(readFileSync(req(args, 'file')));
      const now = nowSeconds();
      const signed = signStatement({
        purpose: opt(args, 'purpose', 'message'),
        namespace: opt(args, 'namespace', 'local'),
        account: opt(args, 'account', fingerprint(publicKeyFromSecret(secretKey))),
        nonce: bigArg(args, 'nonce', '1'),
        issuedAt: now, expiresAt: now + intArg(args, 'expires-in', '3600'), payload,
      }, secretKey);
      writeJson(req(args, 'out'), serializeSignedStatement(signed), force);
      console.log(`Signed. Fingerprint: ${fingerprint(signed.publicKey)}  expires: ${new Date(signed.statement.expiresAt * 1000).toISOString()}`);
      return 0;
    }
    case 'verify': {
      const signed = parseSignedStatement(readJson(req(args, 'signed')));
      const ok = verifySignedStatement(signed);
      console.log(ok ? `VALID  ${signed.statement.namespace} ${signed.statement.account} nonce=${signed.statement.nonce} ${fingerprint(signed.publicKey)}` : 'INVALID (bad signature, tampered fields, or expired)');
      return ok ? 0 : 1;
    }
    case 'attestation-message': {
      const secretKey = loadSecretKey(req(args, 'key'));
      const now = nowSeconds();
      const prepared = prepareMigrationAttestation({
        chainId: bigArg(args, 'chain-id', ''), account: req(args, 'account'),
        nonce: bigArg(args, 'nonce', '1'), issuedAt: now,
        expiresAt: now + intArg(args, 'expires-in', '86400'),
      }, secretKey);
      writeJson(req(args, 'out'), serializeAttestation(prepared), force);
      console.log('Sign EXACTLY this message in your own EVM wallet (personal_sign / signMessage).\nDo not paste your private key anywhere.\n\n-----8<-----\n' +
        `${prepared.message}\n----->8-----\n\nThen run: pq-crypto attestation-complete --pending ${req(args, 'out')} --evm-signature 0x... --out attestation.json`);
      return 0;
    }
    case 'attestation-complete': {
      const prepared = parsePreparedAttestation(readJson(req(args, 'pending')));
      const att = completeMigrationAttestation(prepared, req(args, 'evm-signature'));
      if (!verifyMigrationAttestation(att)) throw new Error('attestation does not verify (wrong wallet, wrong message, or expired) — not written');
      writeJson(req(args, 'out'), serializeAttestation(att), force);
      console.log(`Attestation complete and verified for ${att.account} on chain ${att.chainId}.`);
      return 0;
    }
    case 'attestation-verify': {
      const att = parseMigrationAttestation(readJson(req(args, 'file')));
      const ok = verifyMigrationAttestation(att);
      console.log(ok ? `VALID  ${att.account} chain=${att.chainId} nonce=${att.nonce} ${fingerprint(att.pqPublicKey)}` : 'INVALID (bad signature, tampered fields, or expired)');
      return ok ? 0 : 1;
    }
    default:
      console.error(`unknown command: ${cmd}\n\n${HELP}`);
      return 2;
  }
}

try { process.exitCode = main(); }
catch (err) { console.error(`Error: ${err instanceof Error ? err.message : String(err)}`); process.exitCode = 1; }
