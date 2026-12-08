// Unit tests for the wallet core. Run from wallet/:  node --test test/core.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encode, encodeCall, decode, decodeCall, toHex, fromHex, keccak, checksum, parseAddress, concatBytes } from '../core/abi.js';
import * as falcon from '../core/falcon.js';
import * as slh from '../core/slh.js';
import * as S from '../core/seal.js';
import { lock, unlock, backupCode, readBackupCode } from '../core/keystore.js';
import { explainRevert, Chain } from '../core/rpc.js';
import { createAddress, rlpInteger, launchPlan, checkLaunchMessage, TREASURY_ORDER_DELAY } from '../core/launch.js';
import { SealWallet, decodeListing, listingProblem, orderState, orderFee, findSignedEpoch } from '../core/wallet.js';

const json = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), 'utf8'));
const castV = json('./vectors/abi-cast.json');
const falconV = json('./vectors/falcon-solidity.json');
const nist = json('../../contracts/test/data/falcon512-kat.json');
const openssl = json('../../contracts/test/data/slhdsa128s-openssl.json');

const A = '0x1111111111111111111111111111111111111111';
const B = '0x2222222222222222222222222222222222222222';
const T = '0x3333333333333333333333333333333333333333';
const h = (b) => '0x' + b.repeat(32);
const calls = [
  { target: A, value: 5n, data: '0xdeadbeef' },
  { target: B, value: 0n, data: '0x' },
];
const terms = { deadline: 1n, relayerFee: 2n, relayer: T, minGas: 4n };

// ------------------------------------------------------------------ ABI

test('ABI encoding matches Foundry cast', () => {
  assert.equal(toHex(encode(['(address,uint256,bytes)[]'], [calls.map((c) => [c.target, c.value, c.data])])), castV.V1);
  assert.equal(S.call.queue(calls, terms, '0x0102', '0x'), castV.V2);
  assert.equal(
    toHex(encode(['bytes32', 'uint256', 'address', 'uint64', '(address,bytes32)', '(address,bytes32)'], [h('ab'), 31337n, T, 7n, [A, h('cd')], [B, h('ef')]])),
    castV.V3,
  );
  assert.equal(toHex(encode(['string', 'uint8', 'bool', 'bytes4'], ['héllo', 255, true, '0x1626ba7e'])), castV.V4);
  assert.equal(toHex(S.TAGS.execute), castV.V5);
});

test('ABI decoding reads back what was encoded, and a queue call back into its order', () => {
  const back = S.decodeQueue(castV.V2);
  assert.deepEqual(back.calls, calls);
  assert.deepEqual(back.terms, terms);
  const [pk, sig] = decodeCall(S.SIG.queue, castV.V2).slice(2);
  assert.equal(toHex(pk), '0x0102');
  assert.equal(toHex(sig), '0x');
  assert.deepEqual(decode(['string', 'uint8', 'bool', 'bytes4'], castV.V4), ['héllo', 255n, true, '0x1626ba7e']);
});

test('ABI refuses bad values and bad data', () => {
  assert.throws(() => encode(['uint8'], [256]), /out of range/);
  assert.throws(() => encode(['uint256'], [-1n]), /out of range/);
  assert.throws(() => encode(['address'], ['0x12']), /not an address/);
  assert.throws(() => encode(['bytes32'], ['0x01']), /want 32 bytes/);
  assert.throws(() => encode(['uint256'], [2 ** 60]), /unsafe integer/);
  assert.throws(() => decode(['bytes'], castV.V4.slice(0, 66)), /out of range|too short/);
  const bigOffset = '0x' + 'ff'.repeat(32);
  assert.throws(() => decode(['bytes'], bigOffset), /out of range/);
  assert.throws(() => decode(['bool'], '0x' + '00'.repeat(31) + '02'), /bad bool/);
  assert.throws(() => decode(['address'], '0x' + '01'.repeat(32)), /bad address/);
  assert.throws(() => decodeCall(S.SIG.run, castV.V2), /not a call to/);
  assert.throws(() => fromHex('0x123'), /not hex/);
});

test('checksummed addresses (EIP-55)', () => {
  assert.equal(checksum('0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266'), '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
});

test('typed addresses: a mixed-case address must carry the right checksum', () => {
  const good = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
  assert.equal(parseAddress(good), good.toLowerCase());
  assert.equal(parseAddress('  ' + good + ' '), good.toLowerCase());
  assert.equal(parseAddress(good.toLowerCase()), good.toLowerCase()); // no checksum given
  assert.equal(parseAddress('0x' + good.slice(2).toUpperCase()), good.toLowerCase()); // no checksum given
  // one letter's case flipped: a typo in a checksummed address
  const flipped = good.slice(0, 5) + good[5].toLowerCase() + good.slice(6);
  assert.notEqual(flipped, good);
  assert.throws(() => parseAddress(flipped), /typo/);
  // one character changed, case kept as typed: also caught
  assert.throws(() => parseAddress(good.slice(0, -1) + '7'), /typo/);
  assert.throws(() => parseAddress('0x1234'), /not an address/);
  assert.throws(() => parseAddress(undefined), /not an address/);
});

// ------------------------------------------------------------------ Falcon

test('Falcon key and signature conversions match the Solidity ones (NIST vectors)', () => {
  for (const c of falconV.cases) {
    assert.equal(toHex(falcon.toCompactKey(fromHex(c.pk))), c.compactKey);
    const detached = fromHex(c.detached);
    assert.equal(toHex(falcon.toCompactSig(detached)), c.compactSig);
    const padded = new Uint8Array(666);
    padded.set(detached);
    assert.equal(toHex(falcon.toCompactSig(padded)), c.compactSig, 'padded form');
  }
});

test('noble agrees with the NIST vectors in the standard forms', () => {
  for (const c of falconV.cases) {
    const padded = new Uint8Array(666);
    padded.set(fromHex(c.detached));
    assert.ok(falcon.verifyStandard(padded, fromHex(c.msg), fromHex(c.pk)));
  }
});

test('Falcon conversions refuse what the verifier code refuses', () => {
  const c = falconV.cases[0];
  const pk = fromHex(c.pk);
  const sig = fromHex(c.detached);
  const edit = (b, i, v) => {
    const x = b.slice();
    x[i] = v;
    return x;
  };
  assert.throws(() => falcon.toCompactKey(edit(pk, 0, 0x0a)), /header 0x09/);
  assert.throws(() => falcon.toCompactKey(pk.slice(0, 896)), /897/);
  // first coefficient 0x3fff >= q
  assert.throws(() => falcon.toCompactKey(edit(edit(pk, 1, 0xff), 2, pk[2] | 0xfc)), /not below q/);
  assert.throws(() => falcon.toCompactSig(edit(sig, 0, 0x29)), /header 0x39/);
  assert.throws(() => falcon.toCompactSig(sig.slice(0, 200)), /truncated/);
  const trailing = new Uint8Array(666);
  trailing.set(sig);
  trailing[665] = 1;
  assert.throws(() => falcon.toCompactSig(trailing), /trailing bytes|padding/);
  // "-0": sign bit set, low bits zero, then a 1 stop bit (byte 0x80 then 0x80)
  const minusZero = new Uint8Array(41 + 2);
  minusZero.set(sig.subarray(0, 41));
  minusZero[41] = 0x80;
  minusZero[42] = 0x80;
  assert.throws(() => falcon.toCompactSig(minusZero), /-0/);
  // a coefficient above 2047: sixteen zero high bits
  const tooBig = new Uint8Array(41 + 4);
  tooBig.set(sig.subarray(0, 41));
  assert.throws(() => falcon.toCompactSig(tooBig), /too big/);
});

test('compact packs value i into word i/16 at bit (i%16)*16, as _ZKNOX_NTT_Compact does', () => {
  const a = Array.from({ length: 512 }, (_, i) => i);
  const out = falcon.compact(a);
  for (const i of [0, 1, 15, 16, 300, 511]) {
    const at = 32 * (i >> 4) + 31 - 2 * (i & 15);
    assert.equal((out[at - 1] << 8) | out[at], i);
  }
});

test('Falcon keys from a seed are repeatable, and new signatures convert', () => {
  const seed = new Uint8Array(48).fill(9);
  const a = falcon.keygen(seed);
  const b = falcon.keygen(seed);
  assert.deepEqual(a.publicKey, b.publicKey);
  assert.equal(a.compactKey.length, 1024);
  const m = S.message(h('11'));
  const s = falcon.sign(a.secretKey, a.publicKey, m);
  assert.equal(s.standard.length, 666);
  assert.equal(s.compact.length, 1064);
  assert.deepEqual(s.compact.subarray(0, 40), s.standard.subarray(1, 41));
});

// ------------------------------------------------------------------ SLH-DSA

test('noble SLH-DSA accepts the signatures OpenSSL made (pure FIPS 205, empty context)', () => {
  let n = 0;
  for (const c of openssl.cases.slice(0, 6)) {
    assert.ok(slh.verify(fromHex(c.signature), fromHex(c.message), fromHex(c.pk)), `case ${n}`);
    const bad = fromHex(c.message + '00');
    assert.equal(slh.verify(fromHex(c.signature), bad, fromHex(c.pk)), false);
    n++;
  }
});

test('SLH-DSA keys from a seed are repeatable', () => {
  const seed = new Uint8Array(48).fill(4);
  assert.deepEqual(slh.keygen(seed).publicKey, slh.keygen(seed).publicKey);
  assert.throws(() => slh.keygen(new Uint8Array(32)), /48 bytes/);
});

// ------------------------------------------------------------------ what gets signed

test('keys sign PREFIX || digest, 61 bytes', () => {
  const m = S.message(h('22'));
  assert.equal(m.length, 61);
  assert.equal(new TextDecoder().decode(m.subarray(0, 29)), 'QuantumBoys/v2 signed digest:');
  assert.throws(() => S.message('0x22'), /32 bytes/);
});

test('digests change with every field they cover', () => {
  const at = { chainId: 1n, seal: A, epoch: 0n };
  const base = S.executeDigest(at, 0n, calls, terms);
  const variants = [
    S.executeDigest({ ...at, chainId: 2n }, 0n, calls, terms),
    S.executeDigest({ ...at, seal: B }, 0n, calls, terms),
    S.executeDigest({ ...at, epoch: 1n }, 0n, calls, terms),
    S.executeDigest(at, 1n, calls, terms),
    S.executeDigest(at, 0n, calls.slice(1), terms),
    S.executeDigest(at, 0n, calls, { ...terms, deadline: 2n }),
    S.executeDigest(at, 0n, calls, { ...terms, minGas: 5n }),
    S.executeDigest(at, 0n, calls, terms, true),
  ];
  assert.equal(new Set([base, ...variants]).size, variants.length + 1);
});

// ------------------------------------------------------------------ keystore

test('key files open with the password and nothing else', async () => {
  const secret = new Uint8Array(1281).map((_, i) => i & 0xff);
  const file = await lock(secret, 'correct horse battery', { kind: 'falcon-512', publicKey: '0x09ab' });
  assert.deepEqual(await unlock(JSON.parse(JSON.stringify(file)), 'correct horse battery'), secret);
  await assert.rejects(unlock(file, 'correct horse batterY'), /wrong password/);
  await assert.rejects(unlock({ ...file, info: { ...file.info, publicKey: '0x09ac' } }, 'correct horse battery'), /wrong password or damaged/);
  await assert.rejects(lock(secret, 'short'), /at least 10/);
  await assert.rejects(unlock({ ...file, kdf: { ...file.kdf, N: 2 ** 30 } }, 'x'), /scrypt settings/);
});

test('backup codes read back, and typos are caught', () => {
  const seed = new Uint8Array(48).map((_, i) => (i * 37 + 11) & 0xff);
  const code = backupCode(seed);
  assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){20}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.deepEqual(readBackupCode(code), seed);
  assert.deepEqual(readBackupCode(code.toLowerCase().replace(/-/g, ' ')), seed);
  assert.deepEqual(readBackupCode(code.replace(/0/g, 'O').replace(/1/g, 'I')), seed);
  // change one character anywhere: refused
  for (const i of [0, 17, 50, 80]) {
    const j = code.replace(/-/g, '');
    const swapped = j.slice(0, i) + (j[i] === 'A' ? 'B' : 'A') + j.slice(i + 1);
    assert.throws(() => readBackupCode(swapped), /backup code/);
  }
  assert.throws(() => readBackupCode(code.slice(0, -1)), /want 84/);
  assert.throws(() => readBackupCode(code.replace(/.$/, 'U')), /not a code character/);
});

// ------------------------------------------------------------------ errors

test('revert reasons come out in plain words', () => {
  const sel = (s) => toHex(keccak(s).slice(0, 4));
  assert.match(explainRevert(sel('OrderNotReady()')), /still in its wait/);
  assert.match(explainRevert(sel('BadDelay()')), /3 to 30 days/);
  const inner = sel('ERC721InsufficientApproval(address,uint256)') + '00'.repeat(64);
  const outer = encodeCall('CallFailed(uint256,bytes)', [1n, inner]);
  assert.match(explainRevert(outer), /call 2 of the action failed: not allowed/);
  assert.equal(explainRevert('0x12345678'), null);
});

// ------------------------------------------------------------------ the launch message (cli.js check-launch)

const DEPLOYER = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266'; // anvil's first account
const treasuryKeys = () => ({
  falconPublicKey: falcon.keygen(new Uint8Array(48).fill(7)).publicKey,
  slhPublicKey: slh.keygen(new Uint8Array(48).fill(8)).publicKey,
});

test('contract addresses follow from the deployer and its nonce (CREATE)', () => {
  // The well-known addresses this account's first contracts get on every local chain.
  assert.equal(createAddress(DEPLOYER, 0n), '0x5fbdb2315678afecb367f032d93f642f64180aa3');
  assert.equal(createAddress(DEPLOYER, 1n), '0xe7f1725e7734ce288f8367e1bb143e90bb3f0512');
  assert.equal(createAddress(DEPLOYER, 3n), '0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9');
  assert.deepEqual([...rlpInteger(0n)], [0x80]);
  assert.deepEqual([...rlpInteger(127n)], [0x7f]);
  assert.deepEqual([...rlpInteger(128n)], [0x81, 0x80]);
  assert.deepEqual([...rlpInteger(256n)], [0x82, 0x01, 0x00]);
  assert.notEqual(createAddress(DEPLOYER, 128n), createAddress(DEPLOYER, 127n));
});

test('the launch message is rebuilt from chain, deployer, nonce and the two keys; a wrong one is refused', () => {
  const k = treasuryKeys();
  const p = launchPlan({ chainId: 1n, deployer: DEPLOYER, nonce: 5n, ...k });
  // as DeployQuantumBoys.planFor: verifiers, registry, factory at nonces N..N+3, the template made by the factory
  assert.equal(p.falconVerifier, createAddress(DEPLOYER, 5n));
  assert.equal(p.slhVerifier, createAddress(DEPLOYER, 6n));
  assert.equal(p.registry, createAddress(DEPLOYER, 7n));
  assert.equal(p.factory, createAddress(DEPLOYER, 8n));
  assert.equal(p.implementation, createAddress(p.factory, 1n));
  assert.equal(p.main.keyHash, toHex(keccak(falcon.toCompactKey(k.falconPublicKey))));
  assert.equal(p.backup.keyHash, toHex(keccak(k.slhPublicKey)));
  assert.equal(p.treasury, S.sealAddress(p.factory, p.implementation, p.main, p.backup));
  assert.equal(TREASURY_ORDER_DELAY, 7n * 86400n); // as DeployQuantumBoys.TREASURY_ORDER_DELAY
  assert.equal(p.treasuryOrderDelay, TREASURY_ORDER_DELAY);
  assert.equal(p.digest, S.createDigest({ chainId: 1n, factory: p.factory, seal: p.treasury }, p.main, p.backup, TREASURY_ORDER_DELAY));
  assert.deepEqual(p.message, S.message(p.digest));
  // the compact Falcon key gives the same plan
  assert.equal(launchPlan({ chainId: 1n, deployer: DEPLOYER, nonce: 5n, ...k, falconPublicKey: falcon.toCompactKey(k.falconPublicKey) }).digest, p.digest);

  assert.equal(checkLaunchMessage(p.message, p), true);
  // A swapped sign-this.bin: a Quantum Boys message for anything else (here: a both-keys action
  // on the future treasury Seal) is refused, as is one byte off, or another chain's message.
  const takeover = S.message(S.executeDigest({ chainId: 1n, seal: p.treasury, epoch: 0n }, 0n, calls, terms, true));
  assert.throws(() => checkLaunchMessage(takeover, p), /NOT the launch message/);
  const oneOff = p.message.slice();
  oneOff[60] ^= 1;
  assert.throws(() => checkLaunchMessage(oneOff, p), /NOT the launch message/);
  assert.throws(() => checkLaunchMessage(launchPlan({ chainId: 11155111n, deployer: DEPLOYER, nonce: 5n, ...k }).message, p), /NOT the launch message/);
  assert.throws(() => checkLaunchMessage(new Uint8Array(10), p), /not a launch message at all/);
  // a checksummed deployer with a typo is refused
  assert.throws(() => launchPlan({ chainId: 1n, deployer: '0xF39fd6e51aad88F6F4ce6aB8827279cffFb92266', nonce: 5n, ...k }), /typo/);
});

test('key tool: check-launch and falcon-sign refuse a swapped sign-this.bin; plain signing of a Quantum Boys message needs the check', () => {
  const WALLET = new URL('..', import.meta.url).pathname;
  const dir = mkdtempSync(join(tmpdir(), 'qb-cli-test-'));
  const env = { ...process.env, QB_KEY_PASSWORD: 'unit test only, throwaway' };
  const cli = (...args) => {
    const r = spawnSync('node', ['cli.js', ...args], { cwd: WALLET, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: r.status === 0, out: r.stdout + r.stderr };
  };
  try {
    assert.ok(cli('falcon-keygen', '--out', dir).ok);
    const falconPub = new Uint8Array(readFileSync(join(dir, 'falcon.pub')));
    const slhPub = slh.keygen(new Uint8Array(48).fill(3)).publicKey;
    writeFileSync(join(dir, 'slh.pub'), slhPub);
    // a stand-in SLH-DSA key file: enough for the checks, which all run before any key is opened
    writeFileSync(join(dir, 'slh.key.json'), JSON.stringify({ info: { kind: 'slh-dsa-sha2-128s', publicKey: toHex(slhPub) } }));
    const p = launchPlan({ chainId: 31337n, deployer: DEPLOYER, nonce: 0n, falconPublicKey: falconPub, slhPublicKey: slhPub });
    const good = join(dir, 'sign-this.bin');
    const bad = join(dir, 'swapped.bin');
    writeFileSync(good, p.message);
    writeFileSync(bad, S.message(S.executeDigest({ chainId: 31337n, seal: p.treasury, epoch: 0n }, 0n, calls, terms, true)));
    const launch = ['--chain', '31337', '--deployer', DEPLOYER, '--nonce', '0'];
    const keys = ['--falcon-pub', join(dir, 'falcon.pub'), '--slh-pub', join(dir, 'slh.pub')];

    let r = cli('check-launch', ...launch, ...keys, '--in', good);
    assert.ok(r.ok, r.out);
    assert.match(r.out, new RegExp(`treasury Seal +${checksum(p.treasury)}`));
    assert.match(r.out, new RegExp(`digest +${p.digest}`));
    assert.match(r.out, /sign-this.bin matches/);
    r = cli('check-launch', ...launch, ...keys, '--in', bad);
    assert.equal(r.ok, false);
    assert.match(r.out, /NOT the launch message/);
    r = cli('check-launch', '--chain', '31337', '--deployer', DEPLOYER, '--nonce', '1', ...keys, '--in', good); // wrong nonce
    assert.equal(r.ok, false);

    // Signing: plain signing of a Quantum Boys message is refused; the checked path signs.
    const sig = join(dir, 'falcon.sig');
    r = cli('falcon-sign', '--key', join(dir, 'falcon.key.json'), '--in', good, '--out', sig);
    assert.equal(r.ok, false);
    assert.match(r.out, /rebuilding it itself/);
    r = cli('slh-sign', '--key', join(dir, 'slh.key.json'), '--in', good, '--out', join(dir, 'slh.sig'));
    assert.equal(r.ok, false);
    assert.match(r.out, /rebuilding it itself/);
    r = cli('falcon-sign', '--key', join(dir, 'falcon.key.json'), '--in', bad, '--out', sig, ...launch, '--slh-pub', join(dir, 'slh.pub'));
    assert.equal(r.ok, false);
    assert.match(r.out, /NOT the launch message/);
    r = cli('slh-sign', '--key', join(dir, 'slh.key.json'), '--in', bad, '--out', join(dir, 'slh.sig'), ...launch, '--falcon-pub', join(dir, 'falcon.pub'));
    assert.equal(r.ok, false);
    assert.match(r.out, /NOT the launch message/);
    r = cli('falcon-sign', '--key', join(dir, 'falcon.key.json'), '--in', good, '--out', sig, ...launch, '--slh-pub', join(dir, 'slh.pub'));
    assert.ok(r.ok, r.out);
    const signed = new Uint8Array(readFileSync(sig));
    assert.equal(signed.length, 666);
    assert.ok(falcon.verifyStandard(signed, p.message, falconPub));
    // --raw signs unchecked, with a loud warning; it does not mix with the check
    r = cli('falcon-sign', '--key', join(dir, 'falcon.key.json'), '--in', bad, '--out', join(dir, 'raw.sig'), '--raw');
    assert.ok(r.ok, r.out);
    assert.match(r.out, /WARNING: --raw signs these bytes WITHOUT checking/);
    r = cli('falcon-sign', '--key', join(dir, 'falcon.key.json'), '--in', good, '--out', join(dir, 'raw2.sig'), '--raw', ...launch);
    assert.equal(r.ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------------ listings

test('listings decode with the blind flag, and a blind listing is dead once the reveal is scheduled', () => {
  const seller = '0x' + '44'.repeat(20);
  const words = encode(['address', 'uint96', 'uint64', 'uint64', 'bool'], [seller, 10n ** 17n, 1000n, 3n, true]);
  const l = decodeListing(decode(S.RETURNS.listings, words));
  assert.deepEqual(l, { seller, price: 10n ** 17n, expiry: 1000n, sealEpoch: 3n, blind: true });
  assert.equal(S.RETURNS.listings.length, 5);
  const plain = { ...l, blind: false };
  const at = { now: 500n, revealBlock: 0n, sellerSeal: null };
  assert.equal(listingProblem(l, at), null); // blind, but the reveal is not scheduled yet
  assert.match(listingProblem(l, { ...at, revealBlock: 1234n }), /before the reveal/);
  assert.equal(listingProblem(plain, { ...at, revealBlock: 1234n }), null);
  assert.match(listingProblem({ ...plain, seller: S.ZERO }, at), /not listed/);
  assert.match(listingProblem(plain, { ...at, now: 1001n }), /ended/);
  assert.equal(listingProblem(plain, { ...at, now: 1000n }), null); // buy() allows now == expiry
  assert.match(listingProblem(plain, { ...at, sellerSeal: { epoch: 4n, isProtected: true } }), /changed a key or sounded the alarm/);
  assert.match(listingProblem(plain, { ...at, sellerSeal: { epoch: 3n, isProtected: false } }), /paused/);
  assert.equal(listingProblem(plain, { ...at, sellerSeal: { epoch: 3n, isProtected: true } }), null);
});

// ------------------------------------------------------------------ waiting orders

test('order states: dead only when proved; unknown contents stay live', () => {
  const base = { waiting: true, epoch: 2n, now: 100n };
  assert.equal(orderState({ ...base, waiting: false }), 'gone');
  assert.equal(orderState({ ...base, signedEpoch: 2n, deadline: 200n }), 'live');
  assert.equal(orderState({ ...base, signedEpoch: 2n, deadline: 99n }), 'expired');
  assert.equal(orderState({ ...base, signedEpoch: 1n, deadline: 200n }), 'dead');
  assert.equal(orderState({ ...base }), 'unknown'); // could not read it: never "dead"
  assert.equal(orderState({ ...base, epochMovedAfter: true }), 'dead');

  const at = { chainId: 1n, seal: A, epoch: 3n };
  const order = S.executeDigest({ ...at, epoch: 1n }, 4n, calls, terms);
  assert.equal(findSignedEpoch(at, 4n, { calls, terms }, order), 1n);
  assert.equal(findSignedEpoch(at, 4n, { calls, terms }, order, 1n), 1n);
  assert.equal(findSignedEpoch(at, 5n, { calls, terms }, order), null); // other nonce
  assert.equal(findSignedEpoch(at, 4n, { calls: calls.slice(1), terms }, order), null); // other contents
});

test('order cards show the fee, who gets it, the named sender and the deadline', () => {
  const Q = '0x' + '55'.repeat(20);
  const none = orderFee({ queuedBy: Q, terms: { ...terms, relayerFee: 0n, relayer: S.ZERO } });
  assert.deepEqual(none, { known: true, fee: 0n, payee: Q, relayer: null, deadline: 1n, warn: false });
  const fee = orderFee({ queuedBy: Q.toUpperCase().replace('0X', '0x'), terms });
  assert.equal(fee.fee, 2n);
  assert.equal(fee.payee, Q);
  assert.equal(fee.relayer, T);
  assert.equal(fee.warn, true); // any fee is flagged
  const unknown = orderFee({ queuedBy: Q });
  assert.equal(unknown.known, false);
  assert.equal(unknown.payee, Q);
  assert.equal(unknown.warn, true); // unknown terms could hold any fee
});

/** A stand-in chain for wallet.orders(): events, the Seal's orders() view and transactions. */
function fakeChain({ logs, failed = [], orders = {}, txs = {}, epoch = 0n, now = 100n, throwFor = null }) {
  return {
    async logsInRanges() {
      return { logs, failed };
    },
    async now() {
      return now;
    },
    async transaction(hash) {
      return txs[hash] ?? null;
    },
    async read(to, name, args) {
      if (name === 'epoch') return epoch;
      if (name === 'isProtected') return true;
      if (name === 'orders') {
        if (args[0] === throwFor) throw new Error('node timed out');
        return orders[args[0]] ?? [0n, S.ZERO];
      }
      throw new Error(`unexpected read ${name}`);
    },
  };
}

test('waiting orders: read through forwarders, kept by this device, unknown is not dead, failures are said', async () => {
  const seal = '0x' + '66'.repeat(20);
  const Q = '0x' + '77'.repeat(20);
  const at0 = { chainId: 1n, seal, epoch: 0n };
  const t = { deadline: 10_000n, relayerFee: 0n, relayer: Q, minGas: 0n };
  const mk = (nonce, cs = calls, tt = t) => S.executeDigest(at0, nonce, cs, tt);
  const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
  const queued = (order, nonce, block, tx) => ({ topics: [S.EVENTS.OrderQueued, order, word(nonce)], blockNumber: word(block), logIndex: '0x0', transactionHash: tx, data: '0x' });
  const q = (nonce, cs = calls, tt = t) => S.call.queue(cs, tt, '0x01', '0x02');

  const [o0, o1, o2, o3, o4] = [0, 1, 2, 3, 4].map((n) => mk(BigInt(n)));
  const waiting = Object.fromEntries([o0, o1, o2, o3, o4].map((o) => [o, [200n, Q]]));
  const chain = fakeChain({
    logs: [queued(o0, 0, 10, '0xa0'), queued(o1, 1, 11, '0xa1'), queued(o2, 2, 12, '0xa2'), queued(o3, 3, 13, '0xa3'), queued(o4, 4, 14, '0xa4')],
    orders: waiting,
    txs: {
      '0xa0': { to: seal, input: q(0) }, // straight to the Seal
      '0xa1': { to: '0x' + '88'.repeat(20), input: encodeCall('multicall(bytes[])', [[q(1)]]) }, // through a forwarder
      '0xa2': null, // the node would not give it
      '0xa3': { to: seal, input: q(3, calls.slice(1)) }, // a look-alike that does not hash to the id
      '0xa4': null,
    },
  });
  const w = Object.assign(new SealWallet(chain, { boys: A }), { chainId: 1n });
  const list = await w.orders(seal, { known: { [o4]: { calls, terms: t, epoch: 0n } } });
  const by = Object.fromEntries(list.map((o) => [o.order, o]));
  assert.equal(list.problems.length, 0);
  assert.equal(by[o0].state, 'live');
  assert.equal(by[o0].source, 'chain');
  assert.deepEqual(by[o0].calls, calls.map((c) => ({ ...c, target: c.target.toLowerCase() })));
  assert.equal(by[o1].state, 'live');
  assert.equal(by[o1].source, 'forwarded');
  assert.equal(by[o2].state, 'unknown'); // contents unknown: live until proved otherwise
  assert.equal(by[o2].calls, undefined);
  assert.equal(by[o3].state, 'unknown'); // the look-alike is not taken for the order
  assert.equal(by[o4].state, 'live'); // this device kept its contents
  assert.equal(by[o4].source, 'device');
  assert.equal(by[o0].queuedBy, Q);

  // The alarm sounded after o2 was queued (block 12): o2 is provably dead; o3/o4 came later... here
  // the alarm is logged at block 13, before o3 and o4, so those stay as they were.
  const alarm = { topics: [S.EVENTS.LockedDown, word(1)], blockNumber: word(12), logIndex: '0x1', transactionHash: '0xb0', data: '0x' };
  const chain2 = fakeChain({ logs: [queued(o2, 2, 12, '0xa2'), alarm], orders: waiting, txs: {}, epoch: 1n });
  const w2 = Object.assign(new SealWallet(chain2, { boys: A }), { chainId: 1n });
  assert.equal((await w2.orders(seal))[0].state, 'dead');
  // contents known, signed at epoch 0, the Seal now at epoch 1: dead, from the digest alone
  const chain3 = fakeChain({ logs: [queued(o0, 0, 10, '0xa0')], orders: waiting, txs: { '0xa0': { to: seal, input: q(0) } }, epoch: 1n });
  const w3 = Object.assign(new SealWallet(chain3, { boys: A }), { chainId: 1n });
  assert.equal((await w3.orders(seal))[0].state, 'dead');

  // A range the node refused, and one order whose read failed: both are reported, the rest kept.
  const chain4 = fakeChain({
    logs: [queued(o0, 0, 10, '0xa0'), queued(o1, 1, 11, '0xa1')],
    failed: [{ from: 0n, to: 9n, error: 'range too wide' }],
    orders: waiting,
    txs: { '0xa0': { to: seal, input: q(0) } },
    throwFor: o1,
  });
  const w4 = Object.assign(new SealWallet(chain4, { boys: A }), { chainId: 1n });
  const l4 = await w4.orders(seal);
  assert.equal(l4.length, 2);
  assert.equal(l4.problems.length, 2);
  assert.equal(l4.find((o) => o.order === o0).state, 'live');
  assert.equal(l4.find((o) => o.order === o1).state, 'error');
});

test('events are asked for in block ranges; a refused range is split, and one that stays refused does not drop the rest', async () => {
  const asked = [];
  const provider = {
    async request({ method, params }) {
      if (method === 'eth_blockNumber') return '0x' + (9999).toString(16);
      if (method !== 'eth_getLogs') throw new Error(`unexpected ${method}`);
      const from = Number(BigInt(params[0].fromBlock));
      const to = Number(BigInt(params[0].toBlock));
      asked.push([from, to]);
      if (to - from + 1 > 1000) throw new Error('query returned more than 10000 results / block range too wide');
      if (from <= 4321 && 4321 <= to) throw new Error('node hiccup'); // this part never answers
      return [{ blockNumber: '0x' + from.toString(16) }];
    },
  };
  const r = await new Chain(provider).logsInRanges({ address: A }, { fromBlock: 0n, minSpan: 500n });
  assert.equal(r.toBlock, 9999n);
  assert.ok(r.failed.length >= 1);
  for (const f of r.failed) assert.ok(f.from <= 4321n && 4321n <= f.to && f.to - f.from + 1n <= 500n);
  // everything outside the bad part was read: the answered ranges plus the failed ones cover 0..9999
  const covered = new Set();
  const answered = asked.filter(([f, t]) => t - f + 1 <= 1000 && !(f <= 4321 && 4321 <= t));
  for (const [f, t] of answered) for (let b = f; b <= t; b++) covered.add(b);
  for (const f of r.failed) for (let b = Number(f.from); b <= Number(f.to); b++) covered.add(b);
  assert.equal(covered.size, 10000);
  assert.equal(r.logs.length, answered.length);
});

test("the collection's fee: 10% of a sale, rounded down, as QuantumBoys.feeOf", () => {
  assert.equal(S.FEE_PERCENT, 10n);
  assert.equal(S.feeOf(0n), 0n);
  assert.equal(S.feeOf(9n), 0n);
  assert.equal(S.feeOf(19n), 1n);
  assert.equal(S.feeOf(10n ** 18n), 10n ** 17n);
  assert.equal(S.feeOf(2n ** 256n - 1n), (2n ** 256n - 1n) / 10n);
  assert.equal(S.call.split(), toHex(keccak('split()')).slice(0, 10));
});

test('the wait a holder picks: 3 to 30 days, signed with the rest of the creation message', () => {
  const at = { chainId: 1n, factory: '0x' + '11'.repeat(20), seal: '0x' + '22'.repeat(20) };
  const m = { verifier: '0x' + '33'.repeat(20), keyHash: '0x' + '44'.repeat(32) };
  const b = { verifier: '0x' + '55'.repeat(20), keyHash: '0x' + '66'.repeat(32) };
  assert.equal(S.DEFAULT_ORDER_DELAY, 7n * 86400n);
  for (const bad of [0n, S.MIN_ORDER_DELAY - 1n, S.MAX_ORDER_DELAY + 1n]) {
    assert.throws(() => S.createDigest(at, m, b, bad), /3 to 30 days/);
    assert.throws(() => S.call.setOrderDelay(bad), /3 to 30 days/);
  }
  assert.throws(() => S.createDigest(at, m, b), /Cannot convert|3 to 30 days/); // no default here: the caller says
  const week = S.createDigest(at, m, b, S.DEFAULT_ORDER_DELAY);
  assert.notEqual(week, S.createDigest(at, m, b, S.MAX_ORDER_DELAY));
  assert.equal(S.createDigest(at, m, b, S.MIN_ORDER_DELAY).length, 66);
  assert.equal(S.call.setOrderDelay(S.MAX_ORDER_DELAY), encodeCall('setOrderDelay(uint64)', [30n * 86400n]));
});
