// Talking to a chain through an EIP-1193 provider: the browser wallet (MetaMask and others,
// window.ethereum) or, for the command line and tests, a plain JSON-RPC URL.
// Revert reasons are turned into plain words where the contracts' errors are known.
import { encodeCall, decode, selector, toHex, fromHex, argTypes } from './abi.js';
import { SIG, RETURNS } from './seal.js';

/** A provider for a JSON-RPC URL (a local node, or a node URL you trust). */
export function httpProvider(url) {
  let id = 0;
  return {
    async request({ method, params = [] }) {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
      });
      if (!res.ok) throw new Error(`node answered HTTP ${res.status}`);
      const j = await res.json();
      if (j.error) {
        const e = new Error(j.error.message || 'node error');
        e.code = j.error.code;
        e.data = j.error.data;
        throw e;
      }
      return j.result;
    },
  };
}

// ------------------------------------------------------------------ revert reasons

const ERRORS = {
  'Error(string)': null,
  'Panic(uint256)': 'the contract hit an internal error',
  'CallFailed(uint256,bytes)': null,
  'NotStarted()': 'the sale has not started yet',
  'SaleOver()': 'the sale is over',
  'SoldOut()': 'not that many Boys left',
  'WalletLimit()': 'that would pass the 10-per-wallet limit',
  'WrongPayment()': 'the payment is not the exact price',
  'BadQuantity()': 'the quantity must be at least 1',
  'BadRecipient()': 'that address cannot receive Boys',
  'NotOwner()': 'only the owner can do that',
  'NotListed()': 'that Boy is not listed',
  'BadPrice()': 'that price is not allowed',
  'BadExpiry()': 'that end date is not allowed',
  'ListingExpired()': 'the listing has ended (expired, or the Seal changed a key or sounded the alarm)',
  'ListingPaused()': "the seller's Seal is not protected right now, so its listing can't be bought",
  'NothingToWithdraw()': 'nothing to withdraw',
  'PayFailed()': 'the payment could not be sent',
  'BadKey()': 'the key is not acceptable (empty, the same as the other key, or not the one shown)',
  'Untrusted()': 'that verifier is not trusted (not listed, still waiting, or frozen)',
  'BadSignature()': 'a signature did not check out',
  'SealExists()': 'a Seal for these keys already exists',
  'Expired()': 'the signed action has passed its deadline',
  'WrongRelayer()': 'only the chosen submitter may send this',
  'NotEnoughGas()': 'not enough gas was sent for the calls',
  'BadDelay()': 'the wait must be from 3 to 30 days',
  'FeeFailed()': "the Seal can't pay the submitter's fee",
  'NoRecovery()': 'no such recovery is waiting',
  'RecoveryNotReady()': 'the recovery is still in its 7-day wait',
  'NoOrder()': 'no such order is waiting',
  'OrderNotReady()': 'the order is still in its wait',
  'Locked()': 'the Seal is in lockdown (the backup key sounded the alarm)',
  'AlreadyLocked()': 'the alarm is already sounded (the Seal is locked down); it can be sounded again only after both keys lift the lockdown',
  'NotSelf()': 'only the Seal itself can do that, as a signed action',
  'ERC721NonexistentToken(uint256)': 'that Boy does not exist',
  'ERC721IncorrectOwner(address,uint256,address)': 'that Boy is not owned by the sender',
  'ERC721InsufficientApproval(address,uint256)': 'not allowed to move that Boy',
  'ERC721InvalidReceiver(address)': 'the receiver cannot take Boys',
};

const BY_SELECTOR = new Map(Object.keys(ERRORS).map((s) => [toHex(selector(s)), s]));

/** Plain words for revert data, or null if it is not a known error. */
export function explainRevert(data) {
  if (typeof data !== 'string' || data.length < 10) return null;
  const sig = BY_SELECTOR.get(data.slice(0, 10).toLowerCase());
  if (!sig) return null;
  try {
    const args = decode(argTypes(sig), '0x' + data.slice(10));
    if (sig === 'Error(string)') return args[0];
    if (sig === 'CallFailed(uint256,bytes)') {
      const inner = explainRevert(toHex(args[1]));
      return `call ${Number(args[0]) + 1} of the action failed${inner ? ': ' + inner : ''}`;
    }
  } catch {
    return sig;
  }
  return ERRORS[sig];
}

function revertData(e) {
  for (let x = e, i = 0; x && i < 5; x = x.data ?? x.error ?? x.cause, i++) {
    if (typeof x === 'string' && x.startsWith('0x')) return x;
    if (typeof x?.data === 'string' && x.data.startsWith('0x')) return x.data;
  }
  return null;
}

/** Rethrows a provider error with the contract's reason in plain words, when it is known. */
export function friendly(e) {
  const why = explainRevert(revertData(e));
  if (!why) return e;
  const out = new Error(why);
  out.cause = e;
  return out;
}

// ------------------------------------------------------------------ chain

const hexQ = (n) => '0x' + BigInt(n).toString(16);

export class Chain {
  constructor(provider) {
    this.provider = provider;
  }

  async rpc(method, params = []) {
    try {
      return await this.provider.request({ method, params });
    } catch (e) {
      throw friendly(e);
    }
  }

  async chainId() {
    return BigInt(await this.rpc('eth_chainId'));
  }

  async accounts() {
    return this.rpc('eth_accounts');
  }

  async requestAccounts() {
    return this.rpc('eth_requestAccounts');
  }

  async block(tag = 'latest') {
    return this.rpc('eth_getBlockByNumber', [tag, false]);
  }

  async now() {
    return BigInt((await this.block()).timestamp);
  }

  async blockNumber() {
    return BigInt(await this.rpc('eth_blockNumber'));
  }

  async balance(address) {
    return BigInt(await this.rpc('eth_getBalance', [address, 'latest']));
  }

  async code(address) {
    return this.rpc('eth_getCode', [address, 'latest']);
  }

  /** eth_call with raw calldata; returns 0x hex. */
  async call(to, data, { from, value } = {}) {
    const tx = { to, data };
    if (from) tx.from = from;
    if (value) tx.value = hexQ(value);
    return this.rpc('eth_call', [tx, 'latest']);
  }

  /** Calls a view named in seal.js's SIG table and decodes it; one return value comes back bare. */
  async read(to, name, args = []) {
    const sig = SIG[name];
    if (!sig || !RETURNS[name]) throw new Error(`unknown view: ${name}`);
    const out = decode(RETURNS[name], await this.call(to, encodeCall(sig, args)));
    return out.length === 1 ? out[0] : out;
  }

  async estimateGas(tx) {
    return BigInt(await this.rpc('eth_estimateGas', [this.#tx(tx)]));
  }

  /** Sends a transaction from the connected account; returns its hash. */
  async send(tx) {
    return this.rpc('eth_sendTransaction', [this.#tx(tx)]);
  }

  /** Waits for a transaction; throws with the reason if it reverted. */
  async wait(hash, { timeoutMs = 10 * 60_000, pollMs = 1500 } = {}) {
    const until = Date.now() + timeoutMs;
    for (;;) {
      const r = await this.rpc('eth_getTransactionReceipt', [hash]);
      if (r) {
        if (r.status !== '0x1') throw new Error(`transaction ${hash} failed${await this.#why(hash)}`);
        return r;
      }
      if (Date.now() > until) throw new Error(`transaction ${hash} not mined yet; check it later`);
      await new Promise((ok) => setTimeout(ok, pollMs));
    }
  }

  /** Sends and waits. */
  async sendAndWait(tx) {
    return this.wait(await this.send(tx));
  }

  async transaction(hash) {
    return this.rpc('eth_getTransactionByHash', [hash]);
  }

  async logs(filter) {
    return this.rpc('eth_getLogs', [filter]);
  }

  /**
   * eth_getLogs over [fromBlock, toBlock] in block ranges. Many nodes cap how wide one query may
   * be, so a refused range is split in halves; a range still refused at `minSpan` blocks is noted
   * in `failed` and skipped, so it never drops the ranges around it. The caller must treat any
   * failed range as "not checked", never as "nothing there".
   * Returns { logs, failed: [{ from, to, error }], toBlock }.
   */
  async logsInRanges(filter, { fromBlock = 0n, toBlock, minSpan = 500n, maxRequests = 2000 } = {}) {
    const from0 = BigInt(fromBlock);
    if (minSpan < 1n) minSpan = 1n;
    const to = toBlock === undefined ? await this.blockNumber() : BigInt(toBlock);
    const logs = [];
    const failed = [];
    let span = to - from0 + 1n;
    let ceiling = null; // the smallest range the node has refused
    let requests = 0;
    for (let cur = from0; cur <= to; ) {
      if (requests >= maxRequests) {
        failed.push({ from: cur, to, error: 'too many blocks to search with this node' });
        break;
      }
      const end = cur + span - 1n > to ? to : cur + span - 1n;
      const size = end - cur + 1n;
      requests++;
      try {
        const got = await this.logs({ ...filter, fromBlock: hexQ(cur), toBlock: hexQ(end) });
        if (!Array.isArray(got)) throw new Error('the node gave no list of events');
        logs.push(...got);
        cur = end + 1n;
        if (ceiling === null || span * 2n < ceiling) span *= 2n;
      } catch (e) {
        if (size > minSpan) {
          ceiling = ceiling === null || size < ceiling ? size : ceiling;
          span = size / 2n;
          continue;
        }
        failed.push({ from: cur, to: end, error: e.message ?? String(e) });
        cur = end + 1n;
      }
    }
    return { logs, failed, toBlock: to };
  }

  #tx({ from, to, data, value, gas }) {
    const tx = { from, to, data };
    if (value) tx.value = hexQ(value);
    if (gas) tx.gas = hexQ(gas);
    return tx;
  }

  async #why(hash) {
    // Replay the failed transaction as a call to get its reason. Best effort.
    try {
      const t = await this.transaction(hash);
      await this.rpc('eth_call', [{ from: t.from, to: t.to, data: t.input, value: t.value, gas: t.gas }, t.blockNumber]);
      return '';
    } catch (e) {
      return `: ${e.message}`;
    }
  }
}

export { fromHex };
