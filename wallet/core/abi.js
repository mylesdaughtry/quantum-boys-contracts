// Solidity ABI encoding and decoding, for the types this wallet uses and nothing more.
//
// Types are written as in Solidity signatures: uint256, uint64, uint8, address, bool, bytes32,
// bytes, string, tuples like (address,bytes32), and dynamic arrays like (address,uint256,bytes)[].
// Values: integers as BigInt (numbers accepted when safe), addresses as 0x strings, fixed bytes
// and bytes as Uint8Array or 0x strings, tuples as arrays in field order.
// Decoding returns BigInt, lowercase 0x addresses, 0x strings for fixed bytes, Uint8Array for
// bytes, and arrays for tuples and lists. Every offset and length is bounds-checked, because the
// data comes from a node this wallet does not control.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export const toHex = (b) => '0x' + bytesToHex(b);

export function fromHex(h) {
  if (h instanceof Uint8Array) return h;
  if (typeof h !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(h)) throw new Error(`not hex bytes: ${String(h).slice(0, 80)}`);
  return hexToBytes(h.slice(2));
}

export const keccak = (b) => keccak_256(typeof b === 'string' ? utf8ToBytes(b) : b);
export const keccakHex = (b) => toHex(keccak(b));
export { concatBytes, utf8ToBytes };

export function isAddress(a) {
  return typeof a === 'string' && /^0x[0-9a-fA-F]{40}$/.test(a);
}

/** EIP-55 mixed-case form, for display. */
export function checksum(a) {
  if (!isAddress(a)) throw new Error(`not an address: ${a}`);
  const lower = a.slice(2).toLowerCase();
  const h = bytesToHex(keccak(lower));
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/**
 * An address someone typed or pasted, as lowercase 0x hex. All-lowercase and all-uppercase carry
 * no checksum and are taken as they are; mixed case must be the exact EIP-55 form, so a typo in a
 * checksummed address is caught instead of being shown back with a fresh, valid-looking checksum.
 */
export function parseAddress(text) {
  const a = typeof text === 'string' ? text.trim() : text;
  if (!isAddress(a)) throw new Error('That is not an address (0x and 40 hex characters).');
  const body = a.slice(2);
  if (body !== body.toLowerCase() && body !== body.toUpperCase() && checksum(a) !== a) {
    throw new Error('That address has a typo: its capital letters (the checksum) do not match. Copy it again.');
  }
  return a.toLowerCase();
}

// ------------------------------------------------------------------ types

const cache = new Map();

export function parseType(t) {
  let p = cache.get(t);
  if (!p) cache.set(t, (p = parse(t.trim())));
  return p;
}

function parse(t) {
  if (t.endsWith('[]')) return { kind: 'array', of: parse(t.slice(0, -2)) };
  if (t.startsWith('(')) {
    if (!t.endsWith(')')) throw new Error(`bad tuple type: ${t}`);
    return { kind: 'tuple', items: splitTop(t.slice(1, -1)).map(parse) };
  }
  if (t === 'bytes' || t === 'string' || t === 'address' || t === 'bool') return { kind: t };
  let m = /^uint(\d+)$/.exec(t);
  if (m) {
    const bits = Number(m[1]);
    if (bits < 8 || bits > 256 || bits % 8) throw new Error(`bad type: ${t}`);
    return { kind: 'uint', bits };
  }
  m = /^bytes(\d+)$/.exec(t);
  if (m) {
    const size = Number(m[1]);
    if (size < 1 || size > 32) throw new Error(`bad type: ${t}`);
    return { kind: 'fixed', size };
  }
  throw new Error(`type not supported: ${t}`);
}

function splitTop(s) {
  if (s === '') return [];
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '(') depth++;
    else if (s[i] === ')') depth--;
    else if (s[i] === ',' && depth === 0) {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  }
  out.push(s.slice(start));
  return out;
}

const dynamic = (p) =>
  p.kind === 'bytes' || p.kind === 'string' || p.kind === 'array' || (p.kind === 'tuple' && p.items.some(dynamic));

// ------------------------------------------------------------------ encode

function word(n) {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0 && v > 0n; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function toBigInt(v) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`unsafe integer: ${v}`);
    return BigInt(v);
  }
  if (typeof v === 'string' && /^(0x[0-9a-fA-F]+|\d+)$/.test(v)) return BigInt(v);
  throw new Error(`not an integer: ${v}`);
}

function padRight(b) {
  const len = Math.ceil(b.length / 32) * 32;
  const out = new Uint8Array(len);
  out.set(b);
  return out;
}

function encodeOne(p, v) {
  switch (p.kind) {
    case 'uint': {
      const n = toBigInt(v);
      if (n < 0n || n >> BigInt(p.bits) !== 0n) throw new Error(`out of range for uint${p.bits}: ${n}`);
      return word(n);
    }
    case 'address': {
      if (!isAddress(v)) throw new Error(`not an address: ${v}`);
      const out = new Uint8Array(32);
      out.set(hexToBytes(v.slice(2)), 12);
      return out;
    }
    case 'bool':
      if (typeof v !== 'boolean') throw new Error(`not a bool: ${v}`);
      return word(v ? 1n : 0n);
    case 'fixed': {
      const b = fromHex(v);
      if (b.length !== p.size) throw new Error(`want ${p.size} bytes, got ${b.length}`);
      const out = new Uint8Array(32);
      out.set(b);
      return out;
    }
    case 'bytes':
    case 'string': {
      const b = p.kind === 'string' ? utf8ToBytes(v) : fromHex(v);
      return concatBytes(word(BigInt(b.length)), padRight(b));
    }
    case 'array':
      if (!Array.isArray(v)) throw new Error('want an array');
      return concatBytes(word(BigInt(v.length)), encodeList(v.map(() => p.of), v));
    case 'tuple':
      if (!Array.isArray(v) || v.length !== p.items.length) throw new Error(`want a tuple of ${p.items.length}`);
      return encodeList(p.items, v);
  }
}

function encodeList(types, values) {
  const heads = [];
  const tails = [];
  let headLen = 0;
  for (const p of types) headLen += dynamic(p) ? 32 : staticSize(p);
  let tailLen = 0;
  types.forEach((p, i) => {
    const enc = encodeOne(p, values[i]);
    if (dynamic(p)) {
      heads.push(word(BigInt(headLen + tailLen)));
      tails.push(enc);
      tailLen += enc.length;
    } else heads.push(enc);
  });
  return concatBytes(...heads, ...tails);
}

function staticSize(p) {
  return p.kind === 'tuple' ? p.items.reduce((s, q) => s + staticSize(q), 0) : 32;
}

/** abi.encode(values...) for the given types. */
export function encode(types, values) {
  if (types.length !== values.length) throw new Error(`want ${types.length} values, got ${values.length}`);
  return encodeList(types.map(parseType), values);
}

// ------------------------------------------------------------------ functions

/** The argument types of a signature like "createSeal((address,bytes32),bytes)". */
export function argTypes(signature) {
  const i = signature.indexOf('(');
  if (i < 1 || !signature.endsWith(')')) throw new Error(`bad signature: ${signature}`);
  return splitTop(signature.slice(i + 1, -1));
}

export const selector = (signature) => keccak(signature).slice(0, 4);

/** Calldata for a call to `signature` with `args`, as 0x hex. */
export function encodeCall(signature, args = []) {
  return toHex(concatBytes(selector(signature), encode(argTypes(signature), args)));
}

/** Decodes calldata made for `signature`; refuses another selector. */
export function decodeCall(signature, data) {
  const b = fromHex(data);
  const sel = selector(signature);
  if (b.length < 4 || b[0] !== sel[0] || b[1] !== sel[1] || b[2] !== sel[2] || b[3] !== sel[3]) {
    throw new Error(`calldata is not a call to ${signature}`);
  }
  return decode(argTypes(signature), b.subarray(4));
}

// ------------------------------------------------------------------ decode

function readWord(b, at) {
  if (at < 0 || at + 32 > b.length) throw new Error('ABI data too short');
  let n = 0n;
  for (let i = at; i < at + 32; i++) n = (n << 8n) | BigInt(b[i]);
  return n;
}

function readIndex(b, at) {
  const n = readWord(b, at);
  if (n > BigInt(b.length)) throw new Error('ABI offset or length out of range');
  return Number(n);
}

function decodeOne(p, b, at) {
  switch (p.kind) {
    case 'uint': {
      const n = readWord(b, at);
      if (n >> BigInt(p.bits) !== 0n) throw new Error(`value out of range for uint${p.bits}`);
      return n;
    }
    case 'address': {
      const n = readWord(b, at);
      if (n >> 160n !== 0n) throw new Error('bad address word');
      return '0x' + n.toString(16).padStart(40, '0');
    }
    case 'bool': {
      const n = readWord(b, at);
      if (n > 1n) throw new Error('bad bool word');
      return n === 1n;
    }
    case 'fixed': {
      if (at + 32 > b.length) throw new Error('ABI data too short');
      return toHex(b.slice(at, at + p.size));
    }
    case 'bytes':
    case 'string': {
      const len = readIndex(b, at);
      if (at + 32 + len > b.length) throw new Error('ABI bytes out of range');
      const raw = b.slice(at + 32, at + 32 + len);
      return p.kind === 'string' ? new TextDecoder('utf-8', { fatal: true }).decode(raw) : raw;
    }
    case 'array': {
      const len = readIndex(b, at);
      if (len * 32 > b.length) throw new Error('ABI array too long');
      return decodeList(new Array(len).fill(p.of), b, at + 32);
    }
    case 'tuple':
      return decodeList(p.items, b, at);
  }
}

function decodeList(types, b, base) {
  const out = [];
  let at = base;
  for (const p of types) {
    if (dynamic(p)) {
      out.push(decodeOne(p, b, base + readIndex(b, at)));
      at += 32;
    } else {
      out.push(decodeOne(p, b, at));
      at += staticSize(p);
    }
  }
  return out;
}

/** abi.decode(data, (types...)). */
export function decode(types, data) {
  return decodeList(types.map(parseType), fromHex(data), 0);
}
