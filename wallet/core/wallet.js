// Wallet actions for Quantum Boys Seals, shared by the browser app, the command line and the tests.
//
// The connected account (MetaMask or any EIP-1193 wallet) only pays gas. What it sends carries
// post-quantum signatures made here: the main key (Falcon-512, or SLH-DSA after a Falcon freeze)
// and, when needed, the backup key (SLH-DSA-SHA2-128s).
//
// Before any key signs, the digest is computed here AND read from the contract's own view of it;
// if the two differ the wallet refuses (a bug or a wrong address would show up there, not as a
// signature over the wrong thing).
//
// Where the Seal factory, its Seal template and the verifier registry are: pinned in config.js for
// a launched network, and the chain must agree, or the wallet refuses to run. Seal addresses are
// computed only from those pinned values.
import { toHex, encode, decode, parseAddress } from './abi.js';
import * as falcon from './falcon.js';
import * as slh from './slh.js';
import * as S from './seal.js';
import { createAddress } from './launch.js';

const { call: C } = S;
const lc = (a) => a.toLowerCase();
const topicAddress = (t) => lc('0x' + t.slice(26));

// ------------------------------------------------------------------ signers

/**
 * A Falcon-512 key pair (noble's standard forms), as a Seal's main key. Signs digests and returns
 * the verifier's compact form.
 */
export function mainSigner(verifier, { publicKey, secretKey }) {
  const compactKey = falcon.toCompactKey(publicKey);
  return {
    alg: 'falcon-512',
    publicKey: compactKey, // as the Seal stores and checks it
    standardPublicKey: publicKey,
    key: S.key(verifier, compactKey),
    async sign(digest) {
      return falcon.sign(secretKey, publicKey, S.message(digest)).compact;
    },
  };
}

/**
 * An SLH-DSA-SHA2-128s key pair from its 48-byte seed: always the backup key, and the main key
 * too when a Seal moves its main key off a frozen Falcon verifier.
 */
export function slhSigner(verifier, seed) {
  const { publicKey, secretKey } = slh.keygen(seed);
  return {
    alg: 'slh-dsa-sha2-128s',
    publicKey,
    key: S.key(verifier, publicKey),
    async sign(digest) {
      return slh.sign(secretKey, publicKey, S.message(digest));
    },
  };
}

export const backupSigner = slhSigner;

// ------------------------------------------------------------------ pure helpers (tested in core.test.js)

/** listings(id) as an object. */
export function decodeListing([seller, price, expiry, sealEpoch, blind]) {
  return { seller: lc(seller), price, expiry, sealEpoch, blind: blind === true };
}

/**
 * Why a listing can't be bought right now, in plain words, or null if it can.
 * `sellerSeal`: { epoch, isProtected } when the seller is a Seal, else null.
 */
export function listingProblem(l, { now, revealBlock, sellerSeal = null }) {
  if (l.seller === S.ZERO) return 'it is not listed';
  if (now > l.expiry) return 'the listing has ended (its end date passed)';
  if (l.blind && revealBlock !== 0n) {
    return 'it was listed before the reveal, and the reveal is now scheduled, so this listing can never be bought';
  }
  if (sellerSeal) {
    if (sellerSeal.epoch !== l.sealEpoch) return "the seller's Seal changed a key or sounded the alarm since it listed, so the listing has ended";
    if (!sellerSeal.isProtected) return "the seller's Seal is not protected right now (its main key's verifier is not trusted), so the listing is paused";
  }
  return null;
}

/**
 * The epoch an order with these contents was signed for: the one whose digest is the order id,
 * or null if none is (then the contents are not this order's). Tries the current epoch, then
 * `hint`, then every earlier epoch.
 */
export function findSignedEpoch({ chainId, seal, epoch }, nonce, { calls, terms }, order, hint = null) {
  const want = lc(order);
  const tried = new Set();
  const at = (e) => {
    if (tried.has(e)) return false;
    tried.add(e);
    try {
      return S.executeDigest({ chainId, seal, epoch: e }, nonce, calls, terms) === want;
    } catch {
      return false;
    }
  };
  if (at(epoch)) return epoch;
  if (hint !== null && hint !== undefined && BigInt(hint) <= epoch && at(BigInt(hint))) return BigInt(hint);
  for (let e = epoch - 1n; e >= 0n && epoch - e <= 1024n; e--) if (at(e)) return e;
  return null;
}

/**
 * What a waiting order is, from what can be proved:
 *   gone      it ran or was torn up (the Seal holds no such order)
 *   live      its contents are proved (they hash to its id) for the Seal's current epoch, so it
 *             can run once ready
 *   expired   proved contents, but its deadline has passed: it can never run
 *   dead      the epoch moved since it was signed (a key changed or the alarm sounded): proved by
 *             its contents, or by an epoch change logged after it was queued
 *   unknown   waiting, contents not known: treat it as live
 */
export function orderState({ waiting, signedEpoch = null, epoch, deadline = null, now, epochMovedAfter = false }) {
  if (!waiting) return 'gone';
  if (signedEpoch !== null) {
    if (signedEpoch !== epoch) return 'dead';
    if (deadline !== null && now > deadline) return 'expired';
    return 'live';
  }
  return epochMovedAfter ? 'dead' : 'unknown';
}

/**
 * What an order pays and to whom, for its card. The fee goes from the Seal to whoever queued it.
 * `warn` is true for any fee, and when the terms are unknown (then the fee could be anything).
 */
export function orderFee(o) {
  const payee = o.queuedBy ? lc(o.queuedBy) : null;
  if (!o.terms) return { known: false, fee: null, payee, relayer: null, deadline: null, warn: true };
  const fee = BigInt(o.terms.relayerFee ?? 0);
  const relayer = !o.terms.relayer || lc(o.terms.relayer) === S.ZERO ? null : lc(o.terms.relayer);
  return { known: true, fee, payee, relayer, deadline: BigInt(o.terms.deadline), warn: fee !== 0n };
}

// ------------------------------------------------------------------ the wallet

export class SealWallet {
  /**
   * @param chain   a Chain (rpc.js)
   * @param config  { boys, falconVerifier, slhVerifier, sealFactory?, sealImplementation?,
   *                registry?, fromBlock? }: the QuantumBoys contract, the two launch verifiers and,
   *                for a launched network, the pinned factory, template and registry.
   */
  constructor(chain, config) {
    this.chain = chain;
    this.config = config;
    this.fromBlock = BigInt(config.fromBlock ?? 0);
  }

  /** Reads and checks the deployment. Call once before anything else. */
  async load() {
    const { chain, config } = this;
    this.chainId = await chain.chainId();
    this.boys = parseAddress(config.boys);
    const node = { factory: lc(await chain.read(this.boys, 'sealFactory')) };
    node.implementation = lc(await chain.read(node.factory, 'implementation'));
    node.registry = lc(await chain.read(node.factory, 'registry'));

    const pins = { factory: config.sealFactory, implementation: config.sealImplementation, registry: config.registry };
    const given = Object.values(pins).filter(Boolean).length;
    if (given !== 0 && given !== 3) throw new Error('config.js: pin all three of sealFactory, sealImplementation and registry, or none');
    this.pinned = given === 3;
    const names = { factory: 'Seal factory', implementation: 'Seal template', registry: 'verifier registry' };
    for (const k of Object.keys(names)) {
      if (!this.pinned) continue;
      const want = parseAddress(pins[k]);
      if (node[k] !== want) {
        throw new Error(
          `Refusing to run: the chain says the ${names[k]} is ${node[k]}, but this page was built for ${want}. ` +
            'Your node may be lying, or this is not the real Quantum Boys. Use another node.',
        );
      }
    }
    // From here on, only the pinned values (or, for a pasted deployment, what the node said).
    Object.assign(this, node);
    this.fromNode = this.pinned ? null : { ...node };

    // Cheap consistency checks: the factory makes its template in its own constructor (its first
    // creation), and the template names this factory and registry.
    if (createAddress(this.factory, 1n) !== this.implementation) throw new Error('Refusing to run: the Seal template is not the one the factory made');
    const [tf, tr] = await Promise.all([chain.read(this.implementation, 'factory'), chain.read(this.implementation, 'registry')]);
    if (lc(tf) !== this.factory || lc(tr) !== this.registry) throw new Error('Refusing to run: the Seal template belongs to another factory or registry');

    this.falconVerifier = parseAddress(config.falconVerifier);
    this.slhVerifier = parseAddress(config.slhVerifier);
    this.frozen = {};
    for (const [v, alg, name] of [
      [this.falconVerifier, S.ALG.FALCON_512, 'falcon'],
      [this.slhVerifier, S.ALG.SLH_DSA_SHA2_128S, 'slh'],
    ]) {
      const [a, frozen, launch] = await chain.read(this.registry, 'entry', [v]);
      if (Number(a) !== alg || !launch) throw new Error(`${name === 'falcon' ? 'Falcon' : 'SLH-DSA'} verifier ${v} is not a launch verifier of this deployment`);
      // A frozen launch verifier is a warning, not a refusal: holders still need the page to get
      // out (both keys, or a recovery onto a trusted verifier). Only new Seals on it are refused.
      this.frozen[name] = frozen || !(await chain.read(this.registry, 'isTrusted', [v]));
    }
    this.price = await chain.read(this.boys, 'PRICE');
    return this;
  }

  /** The Seal's identity for digests: { chainId, seal, epoch }. */
  async at(seal) {
    return { chainId: this.chainId, seal: lc(seal), epoch: await this.chain.read(seal, 'epoch') };
  }

  async #same(local, name, to, args) {
    const remote = await this.chain.read(to, name, args);
    if (lc(remote) !== lc(local)) {
      throw new Error(`refusing to sign: the wallet's ${name} (${local}) differs from the contract's (${remote})`);
    }
    return local;
  }

  async #trusted(verifier) {
    return this.chain.read(this.registry, 'isTrusted', [verifier]);
  }

  // ---------------------------------------------------------------- Seals

  /** The Seal address for these two keys, computed here from the pinned factory and template, and checked with the factory. */
  async sealAddress(main, backup) {
    const local = S.sealAddress(this.factory, this.implementation, main.key, backup.key);
    return this.#same(local, 'sealAddress', this.factory, [[main.key.verifier, main.key.keyHash], [backup.key.verifier, backup.key.keyHash]]);
  }

  /**
   * Checks the Seal a main key file names: a Seal the pinned factory created, or, if not created
   * yet, the address these keys make with the pinned factory. Returns { seal, created }.
   */
  async checkKeyFile(info, mainKey) {
    const seal = parseAddress(info.seal);
    if (await this.chain.read(this.factory, 'isSeal', [seal])) return { seal, created: true };
    if (!info.backupKeyHash || !info.backupVerifier) throw new Error('This key file does not say which backup key goes with it, and its Seal does not exist.');
    const want = S.sealAddress(this.factory, this.implementation, mainKey, { verifier: info.backupVerifier, keyHash: info.backupKeyHash });
    if (want !== seal) {
      throw new Error("This key file names a Seal that its keys don't make, and no such Seal exists. Don't use it: anything sent there could be lost.");
    }
    return { seal, created: false };
  }

  /** Creates the Seal for these keys (both sign); its orders wait `orderDelay` seconds. Returns its address. */
  async createSeal(from, main, backup, orderDelay = S.DEFAULT_ORDER_DELAY) {
    orderDelay = S.checkWait(orderDelay);
    for (const k of [main.key, backup.key]) {
      if (!(await this.#trusted(k.verifier))) throw new Error(`New Seals can't be made on verifier ${k.verifier}: it is not trusted (proved broken).`);
    }
    const seal = await this.sealAddress(main, backup);
    if (await this.chain.read(this.factory, 'isSeal', [seal])) return { seal, existed: true };
    const args = [[main.key.verifier, main.key.keyHash], [backup.key.verifier, backup.key.keyHash], orderDelay];
    const digest = await this.#same(
      S.createDigest({ chainId: this.chainId, factory: this.factory, seal }, main.key, backup.key, orderDelay),
      'createDigest',
      this.factory,
      args,
    );
    const [mainSig, backupSig] = [await main.sign(digest), await backup.sign(digest)];
    const receipt = await this.chain.sendAndWait({
      from,
      to: this.factory,
      data: C.createSeal(main.key, main.publicKey, mainSig, backup.key, backup.publicKey, backupSig, orderDelay),
    });
    return { seal, existed: false, receipt };
  }

  /** Everything about a Seal's state. */
  async state(seal) {
    const r = (name, args) => this.chain.read(seal, name, args);
    const [main, backup, epoch, nonce, runs, recoveryId, lockedDown, locked, isProtected, pending, balance, orderDelay] = await Promise.all([
      r('main'),
      r('backup'),
      r('epoch'),
      r('nonce'),
      r('runs'),
      r('recoveryId'),
      r('lockedDown'),
      r('locked'),
      r('isProtected'),
      r('pendingRecovery'),
      this.chain.balance(seal),
      r('orderDelay'),
    ]);
    const k = ([verifier, keyHash]) => ({ verifier: lc(verifier), keyHash: lc(keyHash) });
    return {
      seal: lc(seal),
      main: k(main),
      backup: k(backup),
      epoch,
      nonce,
      runs,
      recoveryId,
      lockedDown,
      locked,
      isProtected,
      orderDelay,
      backupTrusted: await this.#trusted(backup[0]),
      recovery: pending[3] === 0n ? null : { newMain: k(pending[0]), newBackup: k(pending[1]), id: pending[2], readyAt: pending[3] },
      balance,
    };
  }

  /** Checks a signer is the Seal's main or backup key, before asking it to sign. */
  async #mustBe(seal, which, signer) {
    const [verifier, keyHash] = await this.chain.read(seal, which);
    if (lc(verifier) !== signer.key.verifier || lc(keyHash) !== lc(signer.key.keyHash)) {
      throw new Error(`that is not this Seal's ${which} key`);
    }
  }

  // ---------------------------------------------------------------- verifiers

  /**
   * Every verifier the registry lists (the launch ones, plus any listed since), with whether it is
   * trusted now. `complete` is false if the node would not give every listing.
   */
  async verifiers() {
    const found = new Set([this.falconVerifier, this.slhVerifier]);
    let complete = true;
    try {
      const r = await this.chain.logsInRanges({ address: this.registry, topics: [S.EVENTS.VerifierListed] }, { fromBlock: this.fromBlock });
      complete = r.failed.length === 0;
      for (const l of r.logs) if (l.topics?.[1]) found.add(topicAddress(l.topics[1]));
    } catch {
      complete = false;
    }
    const out = [];
    for (const verifier of found) {
      const [alg, frozen, launch] = await this.chain.read(this.registry, 'entry', [verifier]);
      out.push({ verifier, alg: Number(alg), frozen, launch, trusted: await this.#trusted(verifier) });
    }
    out.complete = complete;
    return out;
  }

  /**
   * The verifier a new key should use. Backup: a trusted SLH-DSA verifier. Main: a trusted Falcon
   * verifier, or, if none is (a Falcon freeze), a trusted SLH-DSA one. Launch verifiers first.
   * Returns { verifier, alg, launch, kind: 'falcon' | 'slh' }.
   */
  async pickVerifier(role) {
    const list = (await this.verifiers()).filter((v) => v.trusted);
    const of = (alg) => list.filter((v) => v.alg === alg).sort((a, b) => Number(b.launch) - Number(a.launch));
    const [f, s] = [of(S.ALG.FALCON_512), of(S.ALG.SLH_DSA_SHA2_128S)];
    if (role === 'backup') {
      if (!s.length) throw new Error('No SLH-DSA verifier is trusted right now, so no backup key can be made.');
      return { ...s[0], kind: 'slh' };
    }
    if (f.length) return { ...f[0], kind: 'falcon' };
    if (s.length) return { ...s[0], kind: 'slh' };
    throw new Error('No verifier is trusted right now, so no main key can be made.');
  }

  // ---------------------------------------------------------------- the box: main-key orders

  /**
   * Terms for an order on `seal`. The deadline must leave room for the Seal's wait (read from it
   * unless `wait` is given): by default the order can run for 7 days after it is ready. Name `relayer` (the account that will send the queue),
   * so nobody can copy the signed order from the public mempool and send it first.
   */
  async orderTerms({ seal, wait, validDays = 7, relayerFee = 0n, relayer = S.ZERO, minGas = 0n } = {}) {
    if (wait === undefined) {
      if (!seal) throw new Error('orderTerms: name the Seal (or its wait)');
      wait = await this.chain.read(seal, 'orderDelay');
    }
    const now = await this.chain.now();
    return { deadline: now + BigInt(wait) + BigInt(validDays) * 86400n, relayerFee, relayer: lc(relayer), minGas };
  }

  /**
   * The main key signs `calls`; the order goes in the box. Returns what's needed to run it.
   * `beforeSend` gets { seal, order, nonce, epoch, calls, terms } once signed, before anything is
   * sent, so the caller can remember the order as its own even if the send never confirms.
   */
  async queue(from, seal, main, calls, terms, { beforeSend } = {}) {
    terms ??= await this.orderTerms({ seal, relayer: from });
    await this.#mustBe(seal, 'main', main);
    const at = await this.at(seal);
    const nonce = await this.chain.read(seal, 'nonce');
    const order = await this.#same(S.executeDigest(at, nonce, calls, terms), 'executeDigest', seal, [
      calls.map((c) => [c.target, BigInt(c.value ?? 0), c.data ?? '0x']),
      [terms.deadline, terms.relayerFee, terms.relayer, terms.minGas],
      nonce,
    ]);
    const sig = await main.sign(order);
    await beforeSend?.({ seal: lc(seal), order, nonce, epoch: at.epoch, calls, terms });
    const receipt = await this.chain.sendAndWait({ from, to: seal, data: C.queue(calls, terms, main.publicKey, sig) });
    const [readyAt] = await this.chain.read(seal, 'orders', [order]);
    return { seal: lc(seal), order, nonce, calls, terms, readyAt, receipt };
  }

  /** Runs a waiting order once its wait has passed. Anyone can send this. */
  async run(from, { seal, calls, terms, nonce }) {
    return this.chain.sendAndWait({ from, to: seal, data: C.run(calls, terms, nonce) });
  }

  /** The main key tears up a waiting order. */
  async cancelOrder(from, seal, main, order) {
    await this.#mustBe(seal, 'main', main);
    const digest = await this.#same(S.cancelOrderDigest(await this.at(seal), order), 'cancelOrderDigest', seal, [order]);
    return this.chain.sendAndWait({ from, to: seal, data: C.cancelOrder(order, main.publicKey, await main.sign(digest)) });
  }

  /**
   * The orders this Seal has queued, from its OrderQueued events (asked for in block ranges).
   * Each one's calls and terms come from `known` (what this device stored when it queued them:
   * { [order]: { calls, terms, epoch } }) or from the transaction that queued it, even through
   * another contract; either way they are used only if they hash to the order's id.
   * Each entry has a `state` (see orderState) or 'error' if it could not be read.
   * The list has `problems`: anything that could not be checked. If it is not empty, the list
   * may be missing orders: never treat it as "no orders".
   */
  async orders(seal, { fromBlock = this.fromBlock, known = {} } = {}) {
    seal = lc(seal);
    const out = [];
    out.problems = [];
    const r = await this.chain.logsInRanges(
      { address: seal, topics: [[S.EVENTS.OrderQueued, S.EVENTS.LockedDown, S.EVENTS.MainKeyChanged, S.EVENTS.BackupKeyChanged]] },
      { fromBlock },
    );
    for (const f of r.failed) out.problems.push(`blocks ${f.from} to ${f.to} could not be read (${f.error})`);
    const pos = (l) => [BigInt(l.blockNumber), BigInt(l.logIndex)];
    const later = (a, b) => a[0] > b[0] || (a[0] === b[0] && a[1] > b[1]);
    const topic0 = (l) => lc(l.topics?.[0] ?? '');
    const epochMoves = r.logs.filter((l) => topic0(l) !== S.EVENTS.OrderQueued).map(pos);
    const queued = r.logs.filter((l) => topic0(l) === S.EVENTS.OrderQueued);
    const [epoch, now] = await Promise.all([this.chain.read(seal, 'epoch'), this.chain.now()]);
    const mainTrusted = await this.chain.read(seal, 'isProtected');

    for (const log of queued) {
      const entry = { seal, order: lc(log.topics[1] ?? ''), tx: log.transactionHash };
      try {
        entry.nonce = BigInt(log.topics[2]);
        entry.blockNumber = BigInt(log.blockNumber);
        const [readyAt, queuedBy] = await this.chain.read(seal, 'orders', [entry.order]);
        Object.assign(entry, { readyAt, queuedBy: lc(queuedBy), waiting: readyAt !== 0n });
        if (entry.waiting) {
          const candidates = [];
          const mine = known[entry.order];
          if (mine?.calls && mine?.terms) candidates.push({ calls: mine.calls, terms: mine.terms, hint: mine.epoch ?? null, source: 'device' });
          try {
            const tx = await this.chain.transaction(log.transactionHash);
            const direct = tx?.to && lc(tx.to) === seal;
            if (tx?.input) for (const c of S.queueCallsIn(tx.input)) candidates.push({ ...c, hint: null, source: direct ? 'chain' : 'forwarded' });
          } catch {
            // then only what this device stored can show the contents
          }
          for (const c of candidates) {
            const e = findSignedEpoch({ chainId: this.chainId, seal, epoch }, entry.nonce, c, entry.order, c.hint);
            if (e !== null) {
              Object.assign(entry, { calls: c.calls, terms: c.terms, signedEpoch: e, source: c.source });
              break;
            }
          }
        }
        entry.state = orderState({
          waiting: entry.waiting,
          signedEpoch: entry.signedEpoch ?? null,
          epoch,
          deadline: entry.terms ? BigInt(entry.terms.deadline) : null,
          now,
          epochMovedAfter: epochMoves.some((p) => later(p, pos(log))),
        });
        if ((entry.state === 'live' || entry.state === 'unknown') && !mainTrusted) entry.blocked = "your main key's verifier is not trusted";
        entry.decoded = entry.state === 'live';
      } catch (e) {
        entry.state = 'error';
        entry.error = e.message ?? String(e);
        out.problems.push(`order ${entry.order.slice(0, 10)}… could not be read (${entry.error})`);
      }
      out.push(entry);
    }
    return out;
  }

  // ---------------------------------------------------------------- the backup key

  async #notLocked(seal, what) {
    if (await this.chain.read(seal, 'lockedDown')) {
      throw new Error(`The alarm is already sounded: the Seal is locked down. ${what}`);
    }
  }

  /** The backup key sounds the alarm: lockdown. Refused if it is already sounded. */
  async lockdown(from, seal, backup) {
    await this.#mustBe(seal, 'backup', backup);
    await this.#notLocked(seal, 'It can be sounded again only after both keys lift the lockdown.');
    const digest = await this.#same(S.lockdownDigest(await this.at(seal)), 'lockdownDigest', seal, []);
    return this.chain.sendAndWait({ from, to: seal, data: C.lockdown(backup.publicKey, await backup.sign(digest)) });
  }

  /**
   * A ready-to-send alarm for a watchtower to hold: the lockdown transaction's calldata, signed
   * now. It works until the Seal's epoch moves (a key change or an alarm), and not while the alarm
   * is already sounded. Anyone holding it can send it; all it can do is lock the Seal down.
   */
  async presignLockdown(seal, backup) {
    await this.#mustBe(seal, 'backup', backup);
    await this.#notLocked(seal, 'An alarm file made now would be useless. Make one after both keys lift the lockdown.');
    const at = await this.at(seal);
    const digest = await this.#same(S.lockdownDigest(at), 'lockdownDigest', seal, []);
    return { chainId: at.chainId, seal: at.seal, epoch: at.epoch, to: at.seal, data: C.lockdown(backup.publicKey, await backup.sign(digest)) };
  }

  /** Both keys sign `calls`, which run at once (no wait, works in lockdown). */
  async executeWithBoth(from, seal, main, backup, calls, { validMinutes = 60, relayerFee = 0n, relayer, minGas = 0n } = {}) {
    await this.#mustBe(seal, 'main', main);
    await this.#mustBe(seal, 'backup', backup);
    const terms = { deadline: (await this.chain.now()) + BigInt(validMinutes) * 60n, relayerFee, relayer: lc(relayer ?? from), minGas };
    const at = await this.at(seal);
    const nonce = await this.chain.read(seal, 'nonce');
    const digest = await this.#same(S.executeDigest(at, nonce, calls, terms, true), 'executeWithBothDigest', seal, [
      calls.map((c) => [c.target, BigInt(c.value ?? 0), c.data ?? '0x']),
      [terms.deadline, terms.relayerFee, terms.relayer, terms.minGas],
      nonce,
    ]);
    const [sig, bsig] = [await main.sign(digest), await backup.sign(digest)];
    return this.chain.sendAndWait({ from, to: seal, data: C.executeWithBoth(calls, terms, main.publicKey, sig, backup.publicKey, bsig) });
  }

  /**
   * "Take back my Seal", for when the backup code may be in other hands too: both keys cancel any
   * recovery, move to a new backup key and lift the lockdown, in one action. If the alarm is not
   * sounded yet, the backup key sounds it first: then nobody holding either old key alone can
   * void the rescue (a second alarm is refused, and a locked Seal takes no main-key orders).
   * `newBackup` is a signer for the new backup key. `onAlarm` is told before the alarm is sent.
   */
  async takeBack(from, seal, main, backup, newBackup, { onAlarm } = {}) {
    await this.#mustBe(seal, 'main', main);
    await this.#mustBe(seal, 'backup', backup);
    let alarm = null;
    if (!(await this.chain.read(seal, 'lockedDown')) && (await this.#trusted(backup.key.verifier))) {
      await onAlarm?.();
      alarm = await this.lockdown(from, seal, backup);
    }
    // The new key's proof covers the epoch, so it is made after the alarm moved it.
    const calls = [
      { target: lc(seal), value: 0n, data: C.cancelRecovery() },
      ...(await this.changeKeyCalls(seal, 'backup', newBackup)),
      { target: lc(seal), value: 0n, data: C.endLockdown() },
    ];
    const receipt = await this.executeWithBoth(from, seal, main, backup, calls);
    return { alarm, receipt };
  }

  // ---------------------------------------------------------------- recovery

  /**
   * The backup key asks to replace the main key (and optionally itself) after 7 days.
   * `newBackupKey` null keeps the current backup.
   */
  async startRecovery(from, seal, backup, newMainKey, newBackupKey = null) {
    await this.#mustBe(seal, 'backup', backup);
    const nb = newBackupKey ?? { verifier: S.ZERO, keyHash: S.ZERO32 };
    const at = await this.at(seal);
    const id = await this.chain.read(seal, 'recoveryId');
    const digest = await this.#same(S.recoveryDigest(at, newMainKey, nb, id), 'recoveryDigest', seal, [
      [newMainKey.verifier, newMainKey.keyHash],
      [nb.verifier, nb.keyHash],
      id,
    ]);
    const receipt = await this.chain.sendAndWait({ from, to: seal, data: C.startRecovery(newMainKey, nb, backup.publicKey, await backup.sign(digest)) });
    return { id, receipt };
  }

  /**
   * A recovery the way the page starts one: the alarm first, if it is not sounded yet, so that
   * whoever may hold the main key can neither cancel the recovery (cancelRecoveryWithSignature is
   * refused in lockdown) nor run orders during the 7 days. Then the recovery request.
   */
  async recover(from, seal, backup, newMainKey, newBackupKey = null, { onAlarm } = {}) {
    await this.#mustBe(seal, 'backup', backup);
    if (!(await this.#trusted(backup.key.verifier))) {
      throw new Error("Your backup key's verifier is not trusted (proved broken), so it can't start a recovery. Use both keys to move the backup key to a trusted verifier.");
    }
    let alarm = null;
    if (!(await this.chain.read(seal, 'lockedDown'))) {
      await onAlarm?.();
      alarm = await this.lockdown(from, seal, backup);
    }
    return { ...(await this.startRecovery(from, seal, backup, newMainKey, newBackupKey)), alarm };
  }

  /** After the wait, the new key(s) prove they are held and take over. */
  async finishRecovery(from, seal, newMain, newBackup = null) {
    const at = await this.at(seal);
    const possession = async (s) => s.sign(await this.#same(S.possessionDigest(at, s.key), 'possessionDigest', seal, [[s.key.verifier, s.key.keyHash]]));
    const data = C.finishRecovery(
      newMain.publicKey,
      await possession(newMain),
      newBackup ? newBackup.publicKey : '0x',
      newBackup ? await possession(newBackup) : '0x',
    );
    return this.chain.sendAndWait({ from, to: seal, data });
  }

  /**
   * The main key cancels recovery request `id` at once (a watchtower can hold this in advance).
   * It works only while the Seal is not locked down, and only for that one request number.
   */
  async presignCancelRecovery(seal, main, id) {
    await this.#mustBe(seal, 'main', main);
    const at = await this.at(seal);
    const digest = await this.#same(S.cancelRecoveryDigest(at, id), 'cancelDigest', seal, [id]);
    return { chainId: at.chainId, seal: at.seal, epoch: at.epoch, id, to: at.seal, data: C.cancelRecoveryWithSignature(id, main.publicKey, await main.sign(digest)) };
  }

  /** Calls that change a key, for queue() or executeWithBoth(): the new key proves possession. */
  async changeKeyCalls(seal, which, newSigner) {
    const at = await this.at(seal);
    const digest = await this.#same(S.possessionDigest(at, newSigner.key), 'possessionDigest', seal, [[newSigner.key.verifier, newSigner.key.keyHash]]);
    const proof = await newSigner.sign(digest);
    const data = which === 'main' ? C.setMain(newSigner.key, newSigner.publicKey, proof) : C.setBackup(newSigner.key, newSigner.publicKey, proof);
    return [{ target: lc(seal), value: 0n, data }];
  }

  /**
   * Seals whose backup key is `keyHash` now, found from the factory's SealCreated events (a Seal
   * that changed to this backup key later is not found: give its address instead).
   * Returns { seals, complete }; complete is false if the node would not give every event.
   */
  async findSealsByBackup(keyHash) {
    const r = await this.chain.logsInRanges({ address: this.factory, topics: [S.EVENTS.SealCreated] }, { fromBlock: this.fromBlock });
    const found = new Set();
    for (const l of r.logs) {
      try {
        const [, [, bh]] = decode([S.KEY_TYPE, S.KEY_TYPE], l.data);
        if (lc(bh) === lc(keyHash) && l.topics?.[1]) found.add(topicAddress(l.topics[1]));
      } catch {
        // not a SealCreated this wallet can read
      }
    }
    const seals = [];
    for (const s of found) {
      if (!(await this.chain.read(this.factory, 'isSeal', [s]))) continue;
      const [, h] = await this.chain.read(s, 'backup');
      if (lc(h) === lc(keyHash)) seals.push(s);
    }
    return { seals, complete: r.failed.length === 0 };
  }

  // ---------------------------------------------------------------- ERC-1271

  /** A both-keys signature another contract will accept from this Seal (ERC-1271). */
  async sign1271(seal, main, backup, hash) {
    const digest = await this.#same(S.erc1271Digest(await this.at(seal), hash), 'erc1271Digest', seal, [hash]);
    return toHex(encode(['bytes', 'bytes', 'bytes', 'bytes'], [main.publicKey, await main.sign(digest), backup.publicKey, await backup.sign(digest)]));
  }

  // ---------------------------------------------------------------- Boys

  /** Mints `quantity` Boys straight into `to` (a Seal: they arrive sealed), paid by `from`. */
  async mint(from, to, quantity) {
    return this.chain.sendAndWait({ from, to: this.boys, data: C.mint(to, quantity), value: this.price * BigInt(quantity) });
  }

  /** Seals a Boy held by the connected account: moves it into the Seal. */
  async sealBoy(from, seal, id) {
    return this.chain.sendAndWait({ from, to: this.boys, data: C.transfer(from, seal, id) });
  }

  /** The call that moves a Boy out of a Seal (to another Seal stays sealed; to a plain wallet unseals). */
  transferCall(seal, to, id) {
    return { target: this.boys, value: 0n, data: C.transfer(seal, to, id) };
  }

  listCall(id, price, expiry) {
    return { target: this.boys, value: 0n, data: C.list(id, price, expiry) };
  }

  cancelListingCall(id) {
    return { target: this.boys, value: 0n, data: C.cancelListing(id) };
  }

  /** A Boy's listing: { seller, price, expiry, sealEpoch, blind }. */
  async listing(id) {
    return decodeListing(await this.chain.read(this.boys, 'listings', [id]));
  }

  /** Why listing `l` can't be bought right now, or null (see listingProblem). */
  async listingProblem(l) {
    const [now, revealBlock] = await Promise.all([this.chain.now(), this.chain.read(this.boys, 'revealBlock')]);
    let sellerSeal = null;
    if (l.seller !== S.ZERO && (await this.chain.read(this.factory, 'isSeal', [l.seller]))) {
      const [epoch, isProtected] = await Promise.all([this.chain.read(l.seller, 'epoch'), this.chain.read(l.seller, 'isProtected')]);
      sellerSeal = { epoch, isProtected };
    }
    return listingProblem(l, { now, revealBlock, sellerSeal });
  }

  /**
   * Buys a listed Boy into `to` (your Seal keeps it sealed), paying exactly the price the buyer
   * confirmed. `confirmed` is { seller, price } as shown to the buyer: if the listing changed
   * since, nothing is sent and the error carries the new listing (`listingChanged`).
   */
  async buy(from, id, to, confirmed) {
    if (!confirmed?.seller || confirmed.price === undefined) throw new Error('buy: give the seller and price the buyer agreed to');
    const price = BigInt(confirmed.price);
    const l = await this.listing(id);
    if (l.seller !== lc(confirmed.seller) || l.price !== price) {
      const e = new Error(`The listing of Boy #${id} changed since you looked. Nothing was sent.`);
      e.listingChanged = l;
      throw e;
    }
    const problem = await this.listingProblem(l);
    if (problem) throw new Error(`Boy #${id} can't be bought: ${problem}. Nothing was sent.`);
    return this.chain.sendAndWait({ from, to: this.boys, data: C.buy(id, to), value: price });
  }

  /**
   * The Boys `owner` holds: candidates from Transfer events to it (asked for in block ranges),
   * each confirmed with ownerOf. If the node won't serve every range, asks ownerOf for every
   * minted Boy (512 at most).
   */
  async boysOf(owner, { fromBlock = this.fromBlock } = {}) {
    const to = '0x' + lc(owner).slice(2).padStart(64, '0');
    let ids;
    try {
      const r = await this.chain.logsInRanges({ address: this.boys, topics: [S.EVENTS.Transfer, null, to] }, { fromBlock });
      if (r.failed.length) throw new Error('some blocks could not be read');
      ids = [...new Set(r.logs.map((l) => Number(BigInt(l.topics[3]))))].sort((a, b) => a - b);
    } catch {
      const total = Number(await this.chain.read(this.boys, 'totalMinted'));
      ids = Array.from({ length: total }, (_, i) => i + 1);
    }
    const out = [];
    for (let i = 0; i < ids.length; i += 32) {
      const batch = ids.slice(i, i + 32);
      const owners = await Promise.all(batch.map((id) => this.chain.read(this.boys, 'ownerOf', [id])));
      batch.forEach((id, j) => lc(owners[j]) === lc(owner) && out.push(id));
    }
    return out;
  }
}
