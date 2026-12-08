// End to end on a throwaway local chain (anvil), with the real verifiers:
//   - the launch is deployed by the deploy script, with treasury keys made and used by cli.js
//     (a real Falcon-512 key, not the dry-run stand-in);
//   - a holder's Seal is made and driven through every action by the wallet core: create, mint
//     into it, seal a Boy, the box (queue, wait, run, tear up), both-keys actions (list, change
//     the backup key, end a lockdown), ERC-1271, a watchtower's pre-signed alarm and recovery
//     cancel, recovery itself;
//   - every digest the wallet computes is compared with the contract's own view;
//   - the pinned factory, template and registry; a backup code finding its Seal; a recovery that
//     sounds the alarm first; "take back my Seal"; and a frozen launch Falcon verifier (the page
//     still loads, and a Seal gets out by recovery onto an SLH-DSA main key and with both keys).
//
// Needs Foundry (anvil, forge) and the contracts built. Run from wallet/:
//   node --test test/e2e.test.js
// It deploys with test/local-deploy.js, which removes what it wrote when done.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { encode, encodeCall, decode, toHex, fromHex, keccak } from '../core/abi.js';
import * as falcon from '../core/falcon.js';
import * as slh from '../core/slh.js';
import * as S from '../core/seal.js';
import { SealWallet, mainSigner, backupSigner, slhSigner } from '../core/wallet.js';
import { unlock, readBackupCode } from '../core/keystore.js';
import { readFileSync } from 'node:fs';
import { deployLocal, ACCOUNTS } from './local-deploy.js';

const { holder: HOLDER, buyer: BUYER, watchtower: WATCHTOWER } = ACCOUNTS;
let local;
let chain;
let wallet;
let plan;
let cfg; // the deployment as config.js would pin it
const st = {}; // shared between the steps below, which run in order
const rand48 = () => crypto.getRandomValues(new Uint8Array(48));

const rpc = (method, params = []) => chain.provider.request({ method, params });
async function warp(seconds) {
  await rpc('evm_increaseTime', [Number(seconds)]);
  await rpc('evm_mine');
}

before(async () => {
  local = await deployLocal({ port: 20000 + Math.floor(Math.random() * 20000) });
  ({ chain, plan } = local);
  st.boys = local.boys;
  cfg = { boys: st.boys, falconVerifier: plan.falconVerifier, slhVerifier: plan.slhDsaVerifier, ...local.pins };
  wallet = await new SealWallet(chain, cfg).load();
});

after(() => local?.stop());

const verify = (verifier, pk, msg, sig) =>
  chain.call(verifier, encodeCall('verify(bytes,bytes,bytes)', [pk, msg, sig])).then((r) => decode(['bool'], r)[0]);

// ------------------------------------------------------------------ the verifiers

test('the live Falcon verifier takes NIST vectors in the forms the wallet makes', async () => {
  const cases = JSON.parse(readFileSync(new URL('./vectors/falcon-solidity.json', import.meta.url), 'utf8')).cases;
  for (const c of cases) {
    const pk = falcon.toCompactKey(fromHex(c.pk));
    const sig = falcon.toCompactSig(fromHex(c.detached));
    assert.equal(await verify(plan.falconVerifier, pk, c.msg, sig), true);
    assert.equal(await verify(plan.falconVerifier, pk, c.msg + '00', sig), false);
  }
});

test('the live verifiers accept new wallet signatures and refuse altered ones', async () => {
  const f = falcon.keygen();
  const m = S.message(toHex(keccak('e2e')));
  const fs = falcon.sign(f.secretKey, f.publicKey, m).compact;
  assert.equal(await verify(plan.falconVerifier, f.compactKey, m, fs), true);
  const bad = fs.slice();
  bad[100] ^= 1;
  assert.equal(await verify(plan.falconVerifier, f.compactKey, m, bad), false);

  const k = slh.keygen();
  const ss = slh.sign(k.secretKey, k.publicKey, m);
  assert.equal(await verify(plan.slhDsaVerifier, k.publicKey, m, ss), true);
  assert.equal(await verify(plan.slhDsaVerifier, k.publicKey, S.message(toHex(keccak('other'))), ss), false);
});

test('the treasury Seal holds the keys the key tool made', async () => {
  const treasury = await chain.read(st.boys, 'treasury');
  assert.equal(treasury, plan.treasurySeal.toLowerCase());
  const [, mainHash] = await chain.read(treasury, 'main');
  const [, backupHash] = await chain.read(treasury, 'backup');
  const { falconPub: fpub, slhPub: spub } = local.treasuryKeys;
  assert.equal(mainHash, toHex(keccak(falcon.toCompactKey(fpub))));
  assert.equal(backupHash, toHex(keccak(spub)));
});

// ------------------------------------------------------------------ a holder's Seal

test('create a Seal', async () => {
  st.main = mainSigner(wallet.falconVerifier, falcon.keygen());
  st.backupSeed = crypto.getRandomValues(new Uint8Array(48));
  st.backup = backupSigner(wallet.slhVerifier, st.backupSeed);
  const r = await wallet.createSeal(HOLDER, st.main, st.backup);
  assert.equal(r.existed, false);
  st.seal = r.seal;
  assert.equal(await chain.read(wallet.factory, 'isSeal', [st.seal]), true);
  const s = await wallet.state(st.seal);
  assert.deepEqual(s.main, st.main.key);
  assert.deepEqual(s.backup, st.backup.key);
  assert.equal(s.epoch, 0n);
  assert.equal(s.isProtected, true);
  assert.equal(s.orderDelay, S.DEFAULT_ORDER_DELAY, 'a new Seal waits a week unless its holder picks otherwise');
  assert.equal((await wallet.createSeal(HOLDER, st.main, st.backup)).existed, true);
  console.log(`  createSeal gas: ${BigInt(r.receipt.gasUsed)}`);
});

test('the pinned factory, template and registry are checked; a key file must name a real Seal', async () => {
  assert.equal(wallet.pinned, true);
  await assert.rejects(new SealWallet(chain, { ...cfg, sealFactory: '0x' + '12'.repeat(20) }).load(), /Refusing to run/);
  await assert.rejects(new SealWallet(chain, { ...cfg, registry: undefined }).load(), /pin all three/);
  const fromNode = await new SealWallet(chain, { boys: cfg.boys, falconVerifier: cfg.falconVerifier, slhVerifier: cfg.slhVerifier }).load();
  assert.equal(fromNode.pinned, false);
  assert.deepEqual(fromNode.fromNode, { factory: wallet.factory, implementation: wallet.implementation, registry: wallet.registry });
  assert.deepEqual(await wallet.checkKeyFile({ seal: st.seal }, st.main.key), { seal: st.seal, created: true });
  const other = mainSigner(wallet.falconVerifier, falcon.keygen());
  const notMade = { seal: '0x' + '34'.repeat(20), backupKeyHash: st.backup.key.keyHash, backupVerifier: st.backup.key.verifier };
  await assert.rejects(wallet.checkKeyFile(notMade, other.key), /don't make/);
  const predicted = S.sealAddress(wallet.factory, wallet.implementation, other.key, st.backup.key);
  assert.equal((await wallet.checkKeyFile({ ...notMade, seal: predicted }, other.key)).created, false);
});

test('the backup code alone finds its Seal', async () => {
  const r = await wallet.findSealsByBackup(st.backup.key.keyHash);
  assert.deepEqual(r.seals, [st.seal]);
  assert.equal(r.complete, true);
  assert.deepEqual((await wallet.findSealsByBackup(toHex(keccak('nobody')))).seals, []);
});

test('Boys minted into the Seal arrive sealed; a Boy from a plain wallet can be sealed', async () => {
  await warp(86400 + 60);
  await wallet.mint(HOLDER, st.seal, 3);
  for (const id of [1, 2, 3]) assert.equal(await chain.read(st.boys, 'isSealed', [id]), true);
  await wallet.mint(HOLDER, HOLDER, 1);
  assert.equal(await chain.read(st.boys, 'isSealed', [4]), false);
  await wallet.sealBoy(HOLDER, st.seal, 4);
  assert.equal(await chain.read(st.boys, 'isSealed', [4]), true);
  assert.deepEqual(await wallet.boysOf(st.seal), [1, 2, 3, 4]);
});

test('an order waits the Seal\'s wait (a week by default) in the box, then anyone can run it', async () => {
  let seen = null;
  const q = await wallet.queue(HOLDER, st.seal, st.main, [wallet.transferCall(st.seal, BUYER, 1)], undefined, { beforeSend: (o) => (seen = o) });
  assert.equal(seen.order, q.order); // remembered before it was sent
  assert.equal(q.terms.relayer, HOLDER); // only the account that queued it may send it
  const now = await chain.now();
  assert.ok(q.readyAt > now + S.DEFAULT_ORDER_DELAY - 60n && q.readyAt <= now + S.DEFAULT_ORDER_DELAY);
  console.log(`  queue gas: ${BigInt(q.receipt.gasUsed)}`);
  await assert.rejects(wallet.run(WATCHTOWER, q), /still in its wait/);

  const listed = await wallet.orders(st.seal);
  assert.equal(listed.length, 1);
  assert.equal(listed[0].order, q.order);
  assert.equal(listed[0].waiting, true);
  assert.equal(listed[0].decoded, true);
  assert.equal(listed[0].state, 'live');
  assert.equal(listed.problems.length, 0);
  assert.deepEqual(listed[0].calls, q.calls.map((c) => ({ ...c, target: c.target.toLowerCase() })));

  await warp(S.DEFAULT_ORDER_DELAY);
  await wallet.run(WATCHTOWER, listed[0]); // rebuilt from the chain, run by someone else
  assert.equal(await chain.read(st.boys, 'ownerOf', [1]), BUYER);
  assert.equal(await chain.read(st.boys, 'isSealed', [1]), false);
  assert.equal((await wallet.orders(st.seal))[0].waiting, false);
});

test('the main key tears up a waiting order', async () => {
  const q = await wallet.queue(HOLDER, st.seal, st.main, [wallet.transferCall(st.seal, BUYER, 2)]);
  await wallet.cancelOrder(HOLDER, st.seal, st.main, q.order);
  assert.equal((await chain.read(st.seal, 'orders', [q.order]))[0], 0n);
  await warp(S.DEFAULT_ORDER_DELAY);
  await assert.rejects(wallet.run(HOLDER, q), /no such order/);
  assert.equal(await chain.read(st.boys, 'ownerOf', [2]), st.seal);
});

test('both keys change the wait at once; new orders wait the new time', async () => {
  await wallet.executeWithBoth(HOLDER, st.seal, st.main, st.backup, [{ target: st.seal, value: 0n, data: S.call.setOrderDelay(S.MAX_ORDER_DELAY) }]);
  assert.equal((await wallet.state(st.seal)).orderDelay, S.MAX_ORDER_DELAY);
  const q = await wallet.queue(HOLDER, st.seal, st.main, [wallet.transferCall(st.seal, BUYER, 2)]);
  const now = await chain.now();
  assert.ok(q.readyAt > now + S.MAX_ORDER_DELAY - 60n && q.readyAt <= now + S.MAX_ORDER_DELAY);
  assert.ok(q.terms.deadline > q.readyAt, 'the terms leave room for the wait');
  await wallet.cancelOrder(HOLDER, st.seal, st.main, q.order);
  await wallet.executeWithBoth(HOLDER, st.seal, st.main, st.backup, [{ target: st.seal, value: 0n, data: S.call.setOrderDelay(S.DEFAULT_ORDER_DELAY) }]);
  assert.equal((await wallet.state(st.seal)).orderDelay, S.DEFAULT_ORDER_DELAY);
});

test('both keys at once: list a Boy, and a buyer buys it', async () => {
  const price = 50_000_000_000_000_000n;
  const expiry = (await chain.now()) + 86400n;
  const r = await wallet.executeWithBoth(HOLDER, st.seal, st.main, st.backup, [wallet.listCall(2, price, expiry)]);
  console.log(`  executeWithBoth gas: ${BigInt(r.gasUsed)}`);
  const [seller, p] = await chain.read(st.boys, 'listings', [2]);
  assert.equal(seller, st.seal);
  assert.equal(p, price);
  const l = await wallet.listing(2);
  assert.equal(l.blind, true); // listed before the reveal (none is scheduled here)
  assert.equal(await wallet.listingProblem(l), null);
  const before = await chain.balance(st.seal);
  const splitter = await chain.read(st.boys, 'royaltySplitter');
  const held = await chain.balance(splitter);
  // the buyer pays the price they confirmed, or nothing
  await assert.rejects(wallet.buy(BUYER, 2, BUYER, { seller: st.seal, price: price - 1n }), /changed since you looked/);
  await wallet.buy(BUYER, 2, BUYER, { seller: st.seal, price });
  assert.equal(await chain.read(st.boys, 'ownerOf', [2]), BUYER);
  // the seller's Seal gets 90%, the fee splitter the collection's 10%
  assert.equal(S.feeOf(price), price / 10n);
  assert.equal(await chain.balance(st.seal), before + price - S.feeOf(price));
  assert.equal(await chain.balance(splitter), held + S.feeOf(price));
});

test("the fee: the wallet's sums are the contract's, and a payout splits it between treasury and artist", async () => {
  for (const p of [0n, 9n, 19n, 10n ** 18n, 123456789012345678901n]) {
    assert.equal(await chain.read(st.boys, 'feeOf', [p]), S.feeOf(p));
  }
  const splitter = await chain.read(st.boys, 'royaltySplitter');
  const [to, amount] = await chain.read(st.boys, 'royaltyInfo', [1, 2n * 10n ** 18n]);
  assert.equal(to, splitter);
  assert.equal(amount, 2n * 10n ** 17n);
  assert.equal(await chain.read(splitter, 'treasury'), plan.treasurySeal.toLowerCase());
  assert.equal(await chain.read(splitter, 'artist'), plan.artistSeal.toLowerCase());

  const held = await chain.balance(splitter);
  assert.ok(held > 0n, 'the sale above left a fee');
  const t0 = await chain.balance(plan.treasurySeal);
  const a0 = await chain.balance(plan.artistSeal);
  await chain.sendAndWait({ from: BUYER, to: splitter, data: S.call.split() }); // anyone may
  assert.equal(await chain.balance(splitter), 0n);
  assert.equal((await chain.balance(plan.artistSeal)) - a0, held / 2n);
  assert.equal((await chain.balance(plan.treasurySeal)) - t0, held - held / 2n);
});

test("the artist's keys from the key tool open as the page opens them, and find the Seal their half waits in", async () => {
  // What the page's openToolKey does: unlock the key tool's Falcon file, check it against its
  // public key, read the backup code the key tool printed, and work out the Seal from both keys.
  const { falconKeyFile, backupCode, password } = local.artist;
  assert.equal(falconKeyFile.info.kind, 'falcon-512');
  assert.ok(!falconKeyFile.info.role && !falconKeyFile.info.seal && !falconKeyFile.info.chainId, 'a key tool file names no Seal or chain');
  await assert.rejects(unlock(falconKeyFile, 'not the password'), /wrong password/);
  const secretKey = await unlock(falconKeyFile, password);
  const main = mainSigner(wallet.falconVerifier, { publicKey: fromHex(falconKeyFile.info.publicKey), secretKey });
  assert.equal(main.key.keyHash, falconKeyFile.info.keyHash.toLowerCase());
  const seed = readBackupCode(backupCode);
  const backup = slhSigner(wallet.slhVerifier, seed);
  seed.fill(0);

  const seal = await wallet.sealAddress(main, backup);
  assert.equal(seal, plan.artistSeal.toLowerCase());
  const waiting = await chain.balance(seal);
  assert.ok(waiting > 0n, "the payout above sent the artist's half here");
  assert.equal(await chain.read(wallet.factory, 'isSeal', [seal]), false);

  const r = await wallet.createSeal(HOLDER, main, backup);
  assert.equal(r.seal, seal);
  assert.equal(await chain.read(wallet.factory, 'isSeal', [seal]), true);
  assert.equal(await chain.balance(seal), waiting, 'creating the Seal keeps what waited at its address');
  // and it is the artist's: the main key can queue an order in its box
  const q = await wallet.queue(HOLDER, seal, main, [{ target: BUYER, value: waiting, data: '0x' }]);
  assert.ok(q, 'the artist queued a payment out');
});

test('ERC-1271: a both-keys signature is valid, for that hash only', async () => {
  const hash = toHex(keccak('an off-chain order'));
  const sig = await wallet.sign1271(st.seal, st.main, st.backup, hash);
  assert.equal(await chain.read(st.seal, 'isValidSignature', [hash, sig]), '0x1626ba7e');
  assert.equal(await chain.read(st.seal, 'isValidSignature', [toHex(keccak('another')), sig]), '0xffffffff');
});

test("a watchtower's pre-signed alarm locks the Seal; both keys lift it", async () => {
  const alarm = await wallet.presignLockdown(st.seal, st.backup);
  const r = await chain.sendAndWait({ from: WATCHTOWER, to: alarm.to, data: alarm.data });
  console.log(`  lockdown gas: ${BigInt(r.gasUsed)}`);
  let s = await wallet.state(st.seal);
  assert.equal(s.locked, true);
  assert.equal(s.epoch, 1n);
  await assert.rejects(wallet.queue(HOLDER, st.seal, st.main, [wallet.transferCall(st.seal, BUYER, 3)]), /lockdown/);
  // the alarm sounds once: the same file again, or a new alarm, is refused while locked
  await assert.rejects(chain.sendAndWait({ from: WATCHTOWER, to: alarm.to, data: alarm.data }), /already sounded|signature did not check out/);
  await assert.rejects(wallet.lockdown(HOLDER, st.seal, st.backup), /already sounded/);
  await assert.rejects(wallet.presignLockdown(st.seal, st.backup), /already sounded/);
  await wallet.executeWithBoth(HOLDER, st.seal, st.main, st.backup, [{ target: st.seal, value: 0n, data: S.call.endLockdown() }]);
  s = await wallet.state(st.seal);
  assert.equal(s.locked, false);
});

test('recovery: a pre-signed cancel stops one; the next finishes after 7 days', async () => {
  const newMain = mainSigner(wallet.falconVerifier, falcon.keygen());
  const cancel = await wallet.presignCancelRecovery(st.seal, st.main, 0n);
  const { id } = await wallet.startRecovery(HOLDER, st.seal, st.backup, newMain.key);
  assert.equal(id, 0n);
  assert.equal((await wallet.state(st.seal)).recovery.id, 0n);
  await chain.sendAndWait({ from: WATCHTOWER, to: cancel.to, data: cancel.data });
  assert.equal((await wallet.state(st.seal)).recovery, null);

  const again = await wallet.startRecovery(HOLDER, st.seal, st.backup, newMain.key);
  assert.equal(again.id, 1n);
  await assert.rejects(wallet.finishRecovery(HOLDER, st.seal, newMain), /7-day wait/);
  await warp(S.RECOVERY_DELAY);
  await wallet.finishRecovery(WATCHTOWER, st.seal, newMain);
  const s = await wallet.state(st.seal);
  assert.deepEqual(s.main, newMain.key);
  assert.deepEqual(s.backup, st.backup.key);
  await assert.rejects(wallet.queue(HOLDER, st.seal, st.main, [wallet.transferCall(st.seal, BUYER, 3)]), /not this Seal's main key/);
  st.main = newMain;
  const q = await wallet.queue(HOLDER, st.seal, st.main, [wallet.transferCall(st.seal, BUYER, 3)]);
  assert.ok(q.readyAt > 0n);
});

test("the page's recovery sounds the alarm first, so the main key can't cancel it; both keys take the Seal back", async () => {
  const cancel = await wallet.presignCancelRecovery(st.seal, st.main, (await wallet.state(st.seal)).recoveryId);
  const thief = mainSigner(wallet.falconVerifier, falcon.keygen());
  const r = await wallet.recover(HOLDER, st.seal, st.backup, thief.key);
  assert.ok(r.alarm, 'the alarm was sounded first');
  let s = await wallet.state(st.seal);
  assert.equal(s.locked, true);
  assert.ok(s.recovery);
  await assert.rejects(chain.sendAndWait({ from: WATCHTOWER, to: cancel.to, data: cancel.data }), /lockdown/);

  const nb = backupSigner(wallet.slhVerifier, rand48());
  const t = await wallet.takeBack(HOLDER, st.seal, st.main, st.backup, nb);
  assert.equal(t.alarm, null); // already sounded
  console.log(`  take back gas: ${BigInt(t.receipt.gasUsed)}`);
  s = await wallet.state(st.seal);
  assert.equal(s.recovery, null);
  assert.equal(s.lockedDown, false);
  assert.deepEqual(s.backup, nb.key);
  assert.deepEqual(s.main, st.main.key);
  st.backup = nb;
});

test('both keys change the backup key (the new key proves it is held)', async () => {
  const newBackup = backupSigner(wallet.slhVerifier, crypto.getRandomValues(new Uint8Array(48)));
  const calls = await wallet.changeKeyCalls(st.seal, 'backup', newBackup);
  await wallet.executeWithBoth(HOLDER, st.seal, st.main, st.backup, calls);
  const s = await wallet.state(st.seal);
  assert.deepEqual(s.backup, newBackup.key);
  await assert.rejects(wallet.lockdown(HOLDER, st.seal, st.backup), /not this Seal's backup key/);
  st.backup = newBackup;
});

// ------------------------------------------------------------------ digests, field by field

test("every digest the wallet computes equals the contract's view", async () => {
  const at = await wallet.at(st.seal);
  const r = (name, args) => chain.read(st.seal, name, args);
  const rand32 = () => toHex(crypto.getRandomValues(new Uint8Array(32)));
  const randAddr = () => toHex(crypto.getRandomValues(new Uint8Array(20)));
  const k = () => ({ verifier: randAddr(), keyHash: rand32() });
  const kt = (x) => [x.verifier, x.keyHash];
  for (let i = 0; i < 5; i++) {
    const calls = Array.from({ length: i }, (_, j) => ({
      target: randAddr(),
      value: BigInt(j * 1e15),
      data: toHex(crypto.getRandomValues(new Uint8Array(j * 37))),
    }));
    const terms = { deadline: 2n ** 40n + BigInt(i), relayerFee: BigInt(i), relayer: randAddr(), minGas: 21000n * BigInt(i) };
    const ct = calls.map((c) => [c.target, c.value, c.data]);
    const tt = [terms.deadline, terms.relayerFee, terms.relayer, terms.minGas];
    const nonce = BigInt(i * 1000);
    assert.equal(S.executeDigest(at, nonce, calls, terms), await r('executeDigest', [ct, tt, nonce]));
    assert.equal(S.executeDigest(at, nonce, calls, terms, true), await r('executeWithBothDigest', [ct, tt, nonce]));
    const h = rand32();
    assert.equal(S.cancelOrderDigest(at, h), await r('cancelOrderDigest', [h]));
    assert.equal(S.erc1271Digest(at, h), await r('erc1271Digest', [h]));
    assert.equal(S.cancelRecoveryDigest(at, BigInt(i)), await r('cancelDigest', [BigInt(i)]));
    const [a, b] = [k(), k()];
    assert.equal(S.recoveryDigest(at, a, b, BigInt(i)), await r('recoveryDigest', [kt(a), kt(b), BigInt(i)]));
    assert.equal(S.possessionDigest(at, a), await r('possessionDigest', [kt(a)]));
  }
  assert.equal(S.lockdownDigest(at), await r('lockdownDigest'));
  // createDigest and sealAddress for keys on the launch verifiers
  const main = { verifier: wallet.falconVerifier, keyHash: rand32() };
  const backup = { verifier: wallet.slhVerifier, keyHash: rand32() };
  const seal = S.sealAddress(wallet.factory, wallet.implementation, main, backup);
  assert.equal(seal, await chain.read(wallet.factory, 'sealAddress', [kt(main), kt(backup)]));
  for (const wait of [S.MIN_ORDER_DELAY, S.DEFAULT_ORDER_DELAY, S.MAX_ORDER_DELAY]) {
    assert.equal(
      S.createDigest({ chainId: wallet.chainId, factory: wallet.factory, seal }, main, backup, wait),
      await chain.read(wallet.factory, 'createDigest', [kt(main), kt(backup), wait]),
    );
  }
  await assert.rejects(chain.read(wallet.factory, 'createDigest', [kt(main), kt(backup), S.MAX_ORDER_DELAY + 1n]));
});

// ------------------------------------------------------------------ a frozen launch verifier (keep last: it can't be undone)

test('after the launch Falcon verifier is frozen: the page loads, new Seals are refused, and Seals get out', async () => {
  // A second Seal, made before the freeze, for the recovery route.
  const main2 = mainSigner(wallet.falconVerifier, falcon.keygen());
  const backup2 = backupSigner(wallet.slhVerifier, rand48());
  const { seal: seal2 } = await wallet.createSeal(HOLDER, main2, backup2);

  // Nobody can forge on the real verifier, so set the registry's frozen flag directly.
  // VerifierRegistry: _entries is slot 0; an Entry packs alg (byte 0), frozen (byte 1), launch (byte 2).
  const slot = toHex(keccak(encode(['address', 'uint256'], [wallet.falconVerifier, 0n])));
  const word = BigInt(await rpc('eth_getStorageAt', [wallet.registry, slot, 'latest']));
  await rpc('anvil_setStorageAt', [wallet.registry, slot, '0x' + (word | (1n << 8n)).toString(16).padStart(64, '0')]);
  const [alg, frozen, launch] = await chain.read(wallet.registry, 'entry', [wallet.falconVerifier]);
  assert.deepEqual([Number(alg), frozen, launch], [S.ALG.FALCON_512, true, true], "VerifierRegistry's storage layout changed: update this test");

  const w = await new SealWallet(chain, cfg).load(); // a warning, not a refusal
  assert.deepEqual(w.frozen, { falcon: true, slh: false });
  await assert.rejects(w.createSeal(HOLDER, mainSigner(w.falconVerifier, falcon.keygen()), backupSigner(w.slhVerifier, rand48())), /can't be made/);
  const pick = await w.pickVerifier('main');
  assert.equal(pick.kind, 'slh');
  assert.equal(pick.verifier, w.slhVerifier);
  assert.equal((await w.state(seal2)).isProtected, false);

  // Recovery onto an SLH-DSA main key, the alarm first.
  const slhMain = slhSigner(pick.verifier, rand48());
  const r = await w.recover(HOLDER, seal2, backup2, slhMain.key);
  assert.ok(r.alarm);
  await warp(S.RECOVERY_DELAY);
  await w.finishRecovery(HOLDER, seal2, slhMain);
  let s = await w.state(seal2);
  assert.deepEqual(s.main, slhMain.key);
  assert.equal(s.isProtected, true);
  assert.equal(s.locked, false);
  const q = await w.queue(HOLDER, seal2, slhMain, []); // the new main key acts alone again
  assert.ok(q.readyAt > 0n);
  console.log(`  queue gas with an SLH-DSA main key: ${BigInt(q.receipt.gasUsed)}`);

  // Both keys: the first Seal (Falcon main key, now frozen) moves its main key to SLH-DSA at once.
  const slhMain1 = slhSigner(pick.verifier, rand48());
  await w.executeWithBoth(HOLDER, st.seal, st.main, st.backup, await w.changeKeyCalls(st.seal, 'main', slhMain1));
  s = await w.state(st.seal);
  assert.deepEqual(s.main, slhMain1.key);
  assert.equal(s.isProtected, true);
});
