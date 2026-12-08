// What a Seal's keys sign, and the calls that carry the signatures, mirroring
// contracts/src/seal/Seal.sol, SealFactory.sol and PQVerify.sol (v2). Every digest here has an
// on-chain view that computes the same thing; the wallet compares the two before it signs
// anything (see wallet.js), and test/e2e.test.js checks each one against a live chain.
import { encode, encodeCall, decodeCall, keccak, toHex, fromHex, concatBytes, utf8ToBytes, isAddress } from './abi.js';

export const PREFIX = utf8ToBytes('QuantumBoys/v2 signed digest:');

const tag = (s) => keccak(s);
export const TAGS = {
  create: tag('QuantumBoys/SealFactory/v2:create'),
  execute: tag('QuantumBoys/Seal/v2:execute'),
  executeWithBoth: tag('QuantumBoys/Seal/v2:execute-with-both'),
  erc1271: tag('QuantumBoys/Seal/v2:erc1271'),
  recover: tag('QuantumBoys/Seal/v2:recover'),
  cancelRecovery: tag('QuantumBoys/Seal/v2:cancel-recovery'),
  possession: tag('QuantumBoys/Seal/v2:possession'),
  cancelOrder: tag('QuantumBoys/Seal/v2:cancel-order'),
  lockdown: tag('QuantumBoys/Seal/v2:lockdown'),
};

/** A Seal's main-key orders wait its own orderDelay, which its holder picks: 3 to 30 days. */
export const MIN_ORDER_DELAY = 3n * 24n * 3600n;
export const MAX_ORDER_DELAY = 30n * 24n * 3600n;
/** What a new Seal waits unless its holder picks otherwise (the treasury waits this too). */
export const DEFAULT_ORDER_DELAY = 7n * 24n * 3600n;
export const RECOVERY_DELAY = 7n * 24n * 3600n;
export const ZERO = '0x0000000000000000000000000000000000000000';
export const ZERO32 = '0x' + '00'.repeat(32);

const KEY = '(address,bytes32)';
const CALL = '(address,uint256,bytes)';
const TERMS = '(uint256,uint256,address,uint256)';
export const KEY_TYPE = KEY;

/** The bytes a key actually signs for `digest`: PREFIX || digest (61 bytes). */
export function message(digest) {
  const d = fromHex(digest);
  if (d.length !== 32) throw new Error('digest: want 32 bytes');
  return concatBytes(PREFIX, d);
}

// ------------------------------------------------------------------ values

/** A Seal key as the contracts store it: { verifier, keyHash }, keyHash = keccak256(public key). */
export function key(verifier, publicKey) {
  if (!isAddress(verifier)) throw new Error(`verifier: not an address: ${verifier}`);
  return { verifier: verifier.toLowerCase(), keyHash: toHex(keccak(fromHex(publicKey))) };
}

const keyTuple = (k) => [k.verifier, k.keyHash];
const callTuple = (c) => [c.target, BigInt(c.value ?? 0), c.data ?? '0x'];
const termsTuple = (t) => [BigInt(t.deadline), BigInt(t.relayerFee ?? 0), t.relayer ?? ZERO, BigInt(t.minGas ?? 0)];

export const callsHash = (calls) => toHex(keccak(encode([CALL + '[]'], [calls.map(callTuple)])));

// ------------------------------------------------------------------ addresses

/** Where SealFactory.cloneDeterministic puts the Seal for these keys (OpenZeppelin Clones, EIP-1167). */
export function sealAddress(factory, implementation, main, backup) {
  const salt = keccak(encode([KEY, KEY], [keyTuple(main), keyTuple(backup)]));
  const initCode = concatBytes(
    fromHex('0x3d602d80600a3d3981f3363d3d373d3d3d363d73'),
    fromHex(implementation),
    fromHex('0x5af43d82803e903d91602b57fd5bf3'),
  );
  const h = keccak(concatBytes(new Uint8Array([0xff]), fromHex(factory), salt, keccak(initCode)));
  return toHex(h.slice(12));
}

// ------------------------------------------------------------------ digests
// `at` is { chainId, seal, epoch } for the Seal the signature is for (epoch as the Seal reports it).

function d(types, values) {
  return toHex(keccak(encode(types, values)));
}

/** Throws unless `orderDelay` (seconds) is a wait a Seal accepts; returns it as a bigint. */
export function checkWait(orderDelay) {
  const w = BigInt(orderDelay);
  if (w < MIN_ORDER_DELAY || w > MAX_ORDER_DELAY) throw new Error('The wait must be from 3 to 30 days.');
  return w;
}

/** What both keys sign to create their Seal, whose orders will wait `orderDelay` seconds. */
export function createDigest({ chainId, factory, seal }, main, backup, orderDelay) {
  return d(
    ['bytes32', 'uint256', 'address', 'address', KEY, KEY, 'uint64'],
    [TAGS.create, chainId, factory, seal, keyTuple(main), keyTuple(backup), checkWait(orderDelay)],
  );
}

/** An order for the box (queue), or with both = true an action for executeWithBoth. */
export function executeDigest({ chainId, seal, epoch }, nonce, calls, terms, both = false) {
  return d(
    ['bytes32', 'uint256', 'address', 'uint64', 'uint256', 'bytes32', TERMS],
    [both ? TAGS.executeWithBoth : TAGS.execute, chainId, seal, epoch, nonce, callsHash(calls), termsTuple(terms)],
  );
}

export const cancelOrderDigest = ({ chainId, seal, epoch }, order) =>
  d(['bytes32', 'uint256', 'address', 'uint64', 'bytes32'], [TAGS.cancelOrder, chainId, seal, epoch, order]);

export const lockdownDigest = ({ chainId, seal, epoch }) =>
  d(['bytes32', 'uint256', 'address', 'uint64'], [TAGS.lockdown, chainId, seal, epoch]);

export const erc1271Digest = ({ chainId, seal, epoch }, hash) =>
  d(['bytes32', 'uint256', 'address', 'uint64', 'bytes32'], [TAGS.erc1271, chainId, seal, epoch, hash]);

export const cancelRecoveryDigest = ({ chainId, seal, epoch }, id) =>
  d(['bytes32', 'uint256', 'address', 'uint64', 'uint64'], [TAGS.cancelRecovery, chainId, seal, epoch, id]);

/** newBackup = { verifier: ZERO, keyHash: ZERO32 } keeps the current backup key. */
export const recoveryDigest = ({ chainId, seal, epoch }, newMain, newBackup, id) =>
  d(
    ['bytes32', 'uint256', 'address', 'uint64', 'uint64', KEY, KEY],
    [TAGS.recover, chainId, seal, epoch, id, keyTuple(newMain), keyTuple(newBackup)],
  );

export const possessionDigest = ({ chainId, seal, epoch }, k) =>
  d(['bytes32', 'uint256', 'address', 'uint64', KEY], [TAGS.possession, chainId, seal, epoch, keyTuple(k)]);

// ------------------------------------------------------------------ function signatures

export const SIG = {
  // SealFactory
  createSeal: `createSeal(${KEY},bytes,bytes,${KEY},bytes,bytes,uint64)`,
  sealAddress: `sealAddress(${KEY},${KEY})`,
  createDigest: `createDigest(${KEY},${KEY},uint64)`,
  isSeal: 'isSeal(address)',
  implementation: 'implementation()',
  registry: 'registry()', // also a Seal's
  factory: 'factory()', // a Seal's (the template's too)
  // Seal: actions
  queue: `queue(${CALL}[],${TERMS},bytes,bytes)`,
  run: `run(${CALL}[],${TERMS},uint256)`,
  cancelOrder: 'cancelOrder(bytes32,bytes,bytes)',
  lockdown: 'lockdown(bytes,bytes)',
  executeWithBoth: `executeWithBoth(${CALL}[],${TERMS},bytes,bytes,bytes,bytes)`,
  cancelRecoveryWithSignature: 'cancelRecoveryWithSignature(uint64,bytes,bytes)',
  startRecovery: `startRecovery(${KEY},${KEY},bytes,bytes)`,
  finishRecovery: 'finishRecovery(bytes,bytes,bytes,bytes)',
  // Seal: only as calls inside a signed action (onlySelf)
  endLockdown: 'endLockdown()',
  setMain: `setMain(${KEY},bytes,bytes)`,
  setBackup: `setBackup(${KEY},bytes,bytes)`,
  cancelRecovery: 'cancelRecovery()',
  setOrderDelay: 'setOrderDelay(uint64)',
  // Seal: views
  main: 'main()',
  backup: 'backup()',
  epoch: 'epoch()',
  nonce: 'nonce()',
  runs: 'runs()',
  recoveryId: 'recoveryId()',
  lockedDown: 'lockedDown()',
  locked: 'locked()',
  orderDelay: 'orderDelay()',
  orders: 'orders(bytes32)',
  pendingRecovery: 'pendingRecovery()',
  isProtected: 'isProtected()',
  executeDigest: `executeDigest(${CALL}[],${TERMS},uint256)`,
  executeWithBothDigest: `executeWithBothDigest(${CALL}[],${TERMS},uint256)`,
  cancelOrderDigest: 'cancelOrderDigest(bytes32)',
  lockdownDigest: 'lockdownDigest()',
  erc1271Digest: 'erc1271Digest(bytes32)',
  cancelDigest: 'cancelDigest(uint64)',
  recoveryDigest: `recoveryDigest(${KEY},${KEY},uint64)`,
  possessionDigest: `possessionDigest(${KEY})`,
  isValidSignature: 'isValidSignature(bytes32,bytes)',
  // VerifierRegistry
  isTrusted: 'isTrusted(address)',
  isTrustedFor: 'isTrustedFor(address,uint8)',
  entry: 'entry(address)',
  algOf: 'algOf(address)',
  // QuantumBoys
  mint: 'mint(address,uint256)',
  safeTransferFrom: 'safeTransferFrom(address,address,uint256)',
  list: 'list(uint256,uint256,uint256)',
  cancelListing: 'cancelListing(uint256)',
  buy: 'buy(uint256,address)',
  claimProceeds: 'claimProceeds()',
  ownerOf: 'ownerOf(uint256)',
  balanceOf: 'balanceOf(address)',
  isSealed: 'isSealed(uint256)',
  tokenURI: 'tokenURI(uint256)',
  listings: 'listings(uint256)',
  revealBlock: 'revealBlock()',
  totalMinted: 'totalMinted()',
  mintedBy: 'mintedBy(address)',
  proceedsOf: 'proceedsOf(address)',
  mintStart: 'mintStart()',
  mintEnd: 'mintEnd()',
  PRICE: 'PRICE()',
  MAX_SUPPLY: 'MAX_SUPPLY()',
  MAX_PER_WALLET: 'MAX_PER_WALLET()',
  sealFactory: 'sealFactory()',
  treasury: 'treasury()',
  royaltySplitter: 'royaltySplitter()',
  feeOf: 'feeOf(uint256)',
  royaltyInfo: 'royaltyInfo(uint256,uint256)',
  // RoyaltySplitter
  split: 'split()',
  artist: 'artist()',
};

// What the views return, for decode().
export const RETURNS = {
  sealAddress: ['address'],
  createDigest: ['bytes32'],
  isSeal: ['bool'],
  implementation: ['address'],
  registry: ['address'],
  factory: ['address'],
  main: [KEY],
  backup: [KEY],
  epoch: ['uint64'],
  nonce: ['uint256'],
  runs: ['uint256'],
  recoveryId: ['uint64'],
  lockedDown: ['bool'],
  locked: ['bool'],
  orderDelay: ['uint64'],
  orders: ['(uint64,address)'],
  pendingRecovery: [`(${KEY},${KEY},uint64,uint64)`],
  isProtected: ['bool'],
  executeDigest: ['bytes32'],
  executeWithBothDigest: ['bytes32'],
  cancelOrderDigest: ['bytes32'],
  lockdownDigest: ['bytes32'],
  erc1271Digest: ['bytes32'],
  cancelDigest: ['bytes32'],
  recoveryDigest: ['bytes32'],
  possessionDigest: ['bytes32'],
  isValidSignature: ['bytes4'],
  isTrusted: ['bool'],
  isTrustedFor: ['bool'],
  entry: ['(uint8,bool,bool,uint64,bytes32)'],
  algOf: ['uint8'],
  ownerOf: ['address'],
  balanceOf: ['uint256'],
  isSealed: ['bool'],
  tokenURI: ['string'],
  // seller, price, expiry, the seller Seal's epoch when it listed, and blind: listed before the
  // reveal (such a listing can never be bought once the reveal is scheduled).
  listings: ['address', 'uint96', 'uint64', 'uint64', 'bool'],
  revealBlock: ['uint256'],
  totalMinted: ['uint256'],
  mintedBy: ['uint256'],
  proceedsOf: ['uint256'],
  mintStart: ['uint256'],
  mintEnd: ['uint256'],
  PRICE: ['uint256'],
  MAX_SUPPLY: ['uint256'],
  MAX_PER_WALLET: ['uint256'],
  sealFactory: ['address'],
  treasury: ['address'],
  royaltySplitter: ['address'],
  feeOf: ['uint256'],
  royaltyInfo: ['address', 'uint256'],
  artist: ['address'],
};

/** The collection's fee on a sale in the built-in market, as QuantumBoys.feeOf: 10%, rounded down. */
export const FEE_PERCENT = 10n;
export const feeOf = (price) => (BigInt(price) * FEE_PERCENT) / 100n;

export const ALG = { FALCON_512: 1, SLH_DSA_SHA2_128S: 2 };

// ------------------------------------------------------------------ calldata

export const call = {
  createSeal: (main, mainPk, mainSig, backup, backupPk, backupSig, orderDelay) =>
    encodeCall(SIG.createSeal, [keyTuple(main), mainPk, mainSig, keyTuple(backup), backupPk, backupSig, checkWait(orderDelay)]),
  queue: (calls, terms, pk, sig) => encodeCall(SIG.queue, [calls.map(callTuple), termsTuple(terms), pk, sig]),
  run: (calls, terms, nonce) => encodeCall(SIG.run, [calls.map(callTuple), termsTuple(terms), nonce]),
  cancelOrder: (order, pk, sig) => encodeCall(SIG.cancelOrder, [order, pk, sig]),
  lockdown: (backupPk, backupSig) => encodeCall(SIG.lockdown, [backupPk, backupSig]),
  executeWithBoth: (calls, terms, pk, sig, bpk, bsig) =>
    encodeCall(SIG.executeWithBoth, [calls.map(callTuple), termsTuple(terms), pk, sig, bpk, bsig]),
  cancelRecoveryWithSignature: (id, pk, sig) => encodeCall(SIG.cancelRecoveryWithSignature, [id, pk, sig]),
  startRecovery: (newMain, newBackup, bpk, bsig) =>
    encodeCall(SIG.startRecovery, [keyTuple(newMain), keyTuple(newBackup), bpk, bsig]),
  finishRecovery: (mainPk, mainPossession, backupPk = '0x', backupPossession = '0x') =>
    encodeCall(SIG.finishRecovery, [mainPk, mainPossession, backupPk, backupPossession]),
  // Calls a Seal makes to itself inside a signed action:
  endLockdown: () => encodeCall(SIG.endLockdown),
  setMain: (k, pk, possession) => encodeCall(SIG.setMain, [keyTuple(k), pk, possession]),
  setBackup: (k, pk, possession) => encodeCall(SIG.setBackup, [keyTuple(k), pk, possession]),
  cancelRecovery: () => encodeCall(SIG.cancelRecovery),
  setOrderDelay: (orderDelay) => encodeCall(SIG.setOrderDelay, [checkWait(orderDelay)]),
  // QuantumBoys
  mint: (to, quantity) => encodeCall(SIG.mint, [to, quantity]),
  transfer: (from, to, id) => encodeCall(SIG.safeTransferFrom, [from, to, id]),
  list: (id, price, expiry) => encodeCall(SIG.list, [id, price, expiry]),
  cancelListing: (id) => encodeCall(SIG.cancelListing, [id]),
  buy: (id, to) => encodeCall(SIG.buy, [id, to]),
  claimProceeds: () => encodeCall(SIG.claimProceeds),
  // RoyaltySplitter: anyone pays out the fees, half to the treasury, half to the artist
  split: () => encodeCall(SIG.split),
};

/** The calls and terms of a queue() transaction, so a waiting order can be run later. */
export function decodeQueue(data) {
  const [calls, terms] = decodeCall(SIG.queue, data);
  return {
    calls: calls.map(([target, value, data]) => ({ target, value, data: toHex(data) })),
    terms: { deadline: terms[0], relayerFee: terms[1], relayer: terms[2], minGas: terms[3] },
  };
}

/**
 * Every queue() call found inside a transaction's input: the input itself, or a queue call
 * forwarded through another contract (a multicall, a smart account), wherever it sits. These are
 * only candidates: the caller must check each against the order id (the digest) before trusting
 * it, so a look-alike can never be taken for the real order.
 */
export function queueCallsIn(input, max = 16) {
  const b = fromHex(input);
  const sel = fromHex(SELECTORS.queue);
  const out = [];
  for (let i = 0; i + 4 <= b.length && out.length < max; i++) {
    if (b[i] !== sel[0] || b[i + 1] !== sel[1] || b[i + 2] !== sel[2] || b[i + 3] !== sel[3]) continue;
    try {
      out.push(decodeQueue(b.subarray(i)));
    } catch {
      // not a whole queue call from here
    }
  }
  return out;
}

const SELECTORS = { queue: toHex(keccak(SIG.queue).slice(0, 4)) };

// ------------------------------------------------------------------ events

export const EVENTS = {
  SealCreated: toHex(keccak(`SealCreated(address,${KEY},${KEY})`)),
  OrderQueued: toHex(keccak('OrderQueued(bytes32,uint256,uint256,address)')),
  // The three that move a Seal's epoch; each carries the new epoch.
  LockedDown: toHex(keccak('LockedDown(uint64)')),
  MainKeyChanged: toHex(keccak(`MainKeyChanged(uint64,${KEY})`)),
  BackupKeyChanged: toHex(keccak(`BackupKeyChanged(uint64,${KEY})`)),
  VerifierListed: toHex(keccak('VerifierListed(address,uint8,uint256,bool)')),
  Transfer: toHex(keccak('Transfer(address,address,uint256)')),
};

/** True if two Seal keys are the same key on the same verifier. */
export const sameKey = (a, b) =>
  !!a && !!b && a.verifier.toLowerCase() === b.verifier.toLowerCase() && a.keyHash.toLowerCase() === b.keyHash.toLowerCase();
