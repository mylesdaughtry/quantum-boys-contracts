// SLH-DSA-SHA2-128s (FIPS 205, pure, empty context) for a Seal's backup key, by @noble/post-quantum.
// Keys and signatures are used on chain as they are: 32-byte public key, 7,856-byte signature.
// The same keys work with OpenSSL 3.5+ (raw public key = the last 32 bytes of its DER form).
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

export const PUBLIC_KEY_LENGTH = 32;
export const SECRET_KEY_LENGTH = 64;
export const SIG_LENGTH = 7856;
export const SEED_LENGTH = 48;

/**
 * A key pair from a 48-byte seed (SK.seed || SK.prf || PK.seed, as FIPS 205's keygen_internal
 * takes them), or a random one. The seed is the whole secret: it is what the backup code holds.
 */
export function keygen(seed) {
  if (seed !== undefined && (!(seed instanceof Uint8Array) || seed.length !== SEED_LENGTH)) {
    throw new Error('SLH-DSA seed: want 48 bytes');
  }
  return slh_dsa_sha2_128s.keygen(seed);
}

/** Signs `message` (a couple of seconds) and checks the signature before returning it. */
export function sign(secretKey, publicKey, message) {
  const sig = slh_dsa_sha2_128s.sign(message, secretKey);
  if (!slh_dsa_sha2_128s.verify(sig, message, publicKey)) throw new Error('SLH-DSA: the new signature does not verify');
  return sig;
}

export const verify = (sig, message, publicKey) => slh_dsa_sha2_128s.verify(sig, message, publicKey);
