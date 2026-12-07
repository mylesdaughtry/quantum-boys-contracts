// Secrets at rest.
//
// Key file: a secret sealed with a password. scrypt (N = 2^17, r = 8, p = 1) turns the password
// into an AES-256-GCM key; the file's public `info` (what kind of key, its public key, its Seal)
// is bound in as associated data, so it can't be swapped for another key's info.
//
// Backup code: the 48-byte seed of the SLH-DSA backup key, written as 84 characters of Crockford
// base32 (no I, L, O or U) in groups of four, with a 4-byte checksum so a mistyped code is caught
// rather than silently giving a different key.
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes, utf8ToBytes, concatBytes } from '@noble/hashes/utils.js';
import { gcm } from '@noble/ciphers/aes.js';
import { toHex, fromHex } from './abi.js';

export const FORMAT = 'quantum-boys-key';
const KDF = { N: 2 ** 17, r: 8, p: 1, dkLen: 32 };
export const MIN_PASSWORD = 10;

function canonical(info) {
  if (info === null || typeof info !== 'object' || Array.isArray(info)) throw new Error('info: want a flat object');
  const out = {};
  for (const k of Object.keys(info).sort()) {
    const v = info[k];
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') throw new Error(`info.${k}: want a string, number or boolean`);
    out[k] = v;
  }
  return utf8ToBytes(JSON.stringify(out));
}

async function deriveKey(password, salt, kdf) {
  if (typeof password !== 'string') throw new Error('password: want text');
  return scryptAsync(password.normalize('NFKC'), salt, { N: kdf.N, r: kdf.r, p: kdf.p, dkLen: 32 });
}

/** Seals `secret` with `password`; returns a JSON-ready object. */
export async function lock(secret, password, info = {}) {
  if (typeof password !== 'string' || [...password].length < MIN_PASSWORD) {
    throw new Error(`password: use at least ${MIN_PASSWORD} characters`);
  }
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await deriveKey(password, salt, KDF);
  const ciphertext = gcm(key, nonce, canonical(info)).encrypt(secret);
  key.fill(0);
  return {
    format: FORMAT,
    version: 1,
    info,
    kdf: { name: 'scrypt', N: KDF.N, r: KDF.r, p: KDF.p, salt: toHex(salt) },
    cipher: { name: 'aes-256-gcm', nonce: toHex(nonce) },
    ciphertext: toHex(ciphertext),
  };
}

/** Opens a key file; throws "wrong password or damaged file" if it doesn't open. */
export async function unlock(file, password) {
  if (!file || file.format !== FORMAT || file.version !== 1) throw new Error('not a Quantum Boys key file');
  const { kdf, cipher } = file;
  if (kdf?.name !== 'scrypt' || cipher?.name !== 'aes-256-gcm') throw new Error('key file: unknown encryption');
  // Refuse settings that are too weak, or so large they would hang the page.
  if (!(kdf.N >= 2 ** 14 && kdf.N <= 2 ** 20 && (kdf.N & (kdf.N - 1)) === 0 && kdf.r >= 8 && kdf.r <= 16 && kdf.p >= 1 && kdf.p <= 4)) {
    throw new Error('key file: unexpected scrypt settings');
  }
  const key = await deriveKey(password, fromHex(kdf.salt), kdf);
  try {
    return gcm(key, fromHex(cipher.nonce), canonical(file.info)).decrypt(fromHex(file.ciphertext));
  } catch {
    throw new Error('wrong password or damaged file');
  } finally {
    key.fill(0);
  }
}

// ------------------------------------------------------------------ backup code

const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const SEED_LEN = 48;
const CHECK_LEN = 4;

const checksumOf = (seed) => sha256(concatBytes(utf8ToBytes('Quantum Boys backup code v1'), seed)).slice(0, CHECK_LEN);

/** The 48-byte backup seed as a code to write down: 21 groups of 4 characters. */
export function backupCode(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_LEN) throw new Error('backup seed: want 48 bytes');
  const data = concatBytes(seed, checksumOf(seed));
  let bits = 0;
  let acc = 0;
  let out = '';
  for (const byte of data) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(acc >> bits) & 31];
    }
    acc &= (1 << bits) - 1;
  }
  if (bits) out += B32[(acc << (5 - bits)) & 31];
  return out.match(/.{1,4}/g).join('-');
}

/** Reads a backup code back into the seed. Accepts any spacing or dashes, any case, and O/I/L as 0/1/1. */
export function readBackupCode(code) {
  const clean = String(code)
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
  const want = Math.ceil(((SEED_LEN + CHECK_LEN) * 8) / 5);
  if (clean.length !== want) throw new Error(`backup code: want ${want} characters, got ${clean.length}`);
  const bytes = [];
  let bits = 0;
  let acc = 0;
  for (const ch of clean) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`backup code: "${ch}" is not a code character`);
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
    acc &= (1 << bits) - 1;
  }
  if (acc !== 0) throw new Error('backup code: a character is wrong (check the last group)');
  const data = Uint8Array.from(bytes);
  const seed = data.slice(0, SEED_LEN);
  const check = data.slice(SEED_LEN);
  const want4 = checksumOf(seed);
  if (check.length !== CHECK_LEN || check.some((b, i) => b !== want4[i])) {
    throw new Error('backup code: a character is wrong (the checksum does not match)');
  }
  return seed;
}
