#!/usr/bin/env node
// The mint allowlist: reads a text file of wallet addresses (one per line; blank lines and lines
// starting with # are skipped), and writes
//   - the Merkle root, to pass to the launch as ALLOWLIST_ROOT, and
//   - allowlist.json next to the input: { root, proofs: { "<address>": ["0x…", …] } }, for the
//     website, which looks up a visitor's proof and passes it to allowlistMint.
// Leaves are keccak256(bytes.concat(keccak256(abi.encode(wallet)))), pairs hashed sorted: the
// OpenZeppelin standard that QuantumBoys.onAllowlist checks.
//
//   node script/allowlist.mjs path/to/addresses.txt
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { keccak_256 } from '../../wallet/vendor/@noble/hashes/sha3.js';

const hex = (b) => `0x${Buffer.from(b).toString('hex')}`;
const bytes = (h) => Uint8Array.from(Buffer.from(h.slice(2), 'hex'));
const cmp = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

export function leaf(address) {
  const word = new Uint8Array(32);
  word.set(bytes(address), 12);
  return keccak_256(keccak_256(word));
}

const pair = (a, b) => keccak_256(cmp(a, b) <= 0 ? cat(a, b) : cat(b, a));

/** Root and proofs for a list of addresses (lowercased, deduplicated). */
export function build(addresses) {
  const list = [...new Set(addresses.map((a) => a.toLowerCase()))];
  for (const a of list) if (!/^0x[0-9a-f]{40}$/.test(a)) throw new Error(`not an address: ${a}`);
  if (!list.length) throw new Error('the list is empty');
  // Leaves sorted, so the same list always gives the same root.
  const leaves = list.map((a) => ({ a, h: leaf(a) })).sort((x, y) => cmp(x.h, y.h));
  const proofs = Object.fromEntries(leaves.map((l) => [l.a, []]));
  let level = leaves.map((l) => ({ h: l.h, who: [l.a] }));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const x = level[i];
      const y = level[i + 1];
      if (!y) { next.push(x); continue; } // an odd one out moves up unchanged
      for (const a of x.who) proofs[a].push(hex(y.h));
      for (const a of y.who) proofs[a].push(hex(x.h));
      next.push({ h: pair(x.h, y.h), who: [...x.who, ...y.who] });
    }
    level = next;
  }
  return { root: hex(level[0].h), count: list.length, proofs };
}

/** Checks a proof the way the contract does. */
export function verify(root, address, proof) {
  let h = leaf(address.toLowerCase());
  for (const p of proof) h = pair(h, bytes(p));
  return hex(h) === root;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const file = process.argv[2];
  if (!file) {
    console.error('usage: node script/allowlist.mjs addresses.txt');
    process.exit(1);
  }
  const lines = readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const out = build(lines);
  for (const [a, p] of Object.entries(out.proofs)) if (!verify(out.root, a, p)) throw new Error(`proof check failed for ${a}`);
  const dest = join(dirname(file), 'allowlist.json');
  writeFileSync(dest, `${JSON.stringify(out, null, 1)}\n`);
  console.log(`${out.count} wallets on the allowlist`);
  console.log(`ALLOWLIST_ROOT=${out.root}`);
  console.log(`proofs for the website: ${dest}`);
}
