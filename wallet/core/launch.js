// The launch message, rebuilt from values a person can check without trusting the machine that
// ran plan(): the chain id, the deployer's address and its nonce, and the treasury's two public
// keys. It mirrors DeployQuantumBoys.s.sol, planFor():
//
//   Falcon verifier   created by the deployer at nonce N
//   SLH-DSA verifier  nonce N + 1
//   registry          nonce N + 2
//   Seal factory      nonce N + 3
//   Seal template     created by the factory's constructor (the factory's nonce 1)
//   treasury Seal     the factory's address for the two treasury keys
//   digest            the factory's createDigest for that Seal
//
// The key tool (cli.js) refuses a sign-this.bin that differs from what this builds.
import { keccak, toHex, fromHex, concatBytes, parseAddress } from './abi.js';
import * as S from './seal.js';
import { toCompactKey } from './falcon.js';

/** RLP of a non-negative integer, as a transaction nonce is written. */
export function rlpInteger(n) {
  let v = BigInt(n);
  if (v < 0n) throw new Error('nonce: want 0 or more');
  if (v === 0n) return new Uint8Array([0x80]);
  if (v < 0x80n) return new Uint8Array([Number(v)]);
  const bytes = [];
  for (; v > 0n; v >>= 8n) bytes.unshift(Number(v & 0xffn));
  if (bytes.length > 8) throw new Error('nonce: too large');
  return new Uint8Array([0x80 + bytes.length, ...bytes]);
}

/** The address of the contract `sender` creates with `nonce` (CREATE). */
export function createAddress(sender, nonce) {
  const from = fromHex(parseAddress(sender));
  const n = rlpInteger(nonce);
  const body = concatBytes(new Uint8Array([0x94]), from, n);
  return toHex(keccak(concatBytes(new Uint8Array([0xc0 + body.length]), body)).slice(12));
}

/**
 * Everything the launch's treasury signature covers.
 * falconPublicKey: the standard 897-byte key (header 0x09) or the verifier's 1,024-byte form.
 * slhPublicKey: the 32 raw bytes.
 */
/** The treasury Seal's wait for main-key orders, as DeployQuantumBoys.TREASURY_ORDER_DELAY. */
export const TREASURY_ORDER_DELAY = S.DEFAULT_ORDER_DELAY;

export function launchPlan({ chainId, deployer, nonce, falconPublicKey, slhPublicKey }) {
  const chain = BigInt(chainId);
  if (chain <= 0n) throw new Error('chain id: want a positive number');
  const n = BigInt(nonce);
  const who = parseAddress(deployer);
  const fpk = fromHex(falconPublicKey);
  const compact = fpk.length === 1024 ? fpk : toCompactKey(fpk);
  const spk = fromHex(slhPublicKey);
  if (spk.length !== 32) throw new Error(`SLH-DSA public key: want 32 bytes, got ${spk.length}`);

  const falconVerifier = createAddress(who, n);
  const slhVerifier = createAddress(who, n + 1n);
  const registry = createAddress(who, n + 2n);
  const factory = createAddress(who, n + 3n);
  const implementation = createAddress(factory, 1n);
  const main = { verifier: falconVerifier, keyHash: toHex(keccak(compact)) };
  const backup = { verifier: slhVerifier, keyHash: toHex(keccak(spk)) };
  if (main.keyHash === backup.keyHash) throw new Error('the two treasury keys are the same');
  const treasury = S.sealAddress(factory, implementation, main, backup);
  const digest = S.createDigest({ chainId: chain, factory, seal: treasury }, main, backup, TREASURY_ORDER_DELAY);
  return {
    chainId: chain,
    deployer: who,
    nonce: n,
    falconVerifier,
    slhVerifier,
    registry,
    factory,
    implementation,
    main,
    backup,
    treasury,
    treasuryOrderDelay: TREASURY_ORDER_DELAY,
    digest,
    message: S.message(digest),
  };
}

/** Throws unless `bytes` is exactly the message `plan` says the treasury keys sign. */
export function checkLaunchMessage(bytes, plan) {
  const m = fromHex(bytes);
  const want = plan.message;
  const same = m.length === want.length && m.every((b, i) => b === want[i]);
  if (same) return true;
  const isSeal = m.length === S.PREFIX.length + 32 && S.PREFIX.every((b, i) => m[i] === b);
  const got = isSeal ? `it holds digest ${toHex(m.subarray(S.PREFIX.length))}` : `it is not a launch message at all (${m.length} bytes)`;
  throw new Error(
    `sign-this.bin is NOT the launch message for these values: ${got}, but the launch needs ${plan.digest}. ` +
      'Do not sign it. Check the chain, deployer and nonce, and both public keys; if they are right, the file was changed.',
  );
}

export const CHAIN_NAMES = { 1: 'Ethereum mainnet', 11155111: 'Sepolia test network', 17000: 'Holesky test network', 31337: 'a local test chain' };
