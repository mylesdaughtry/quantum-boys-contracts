// Falcon-512 for Seals: keys and signatures made by @noble/post-quantum (NIST round 3, SHAKE256),
// converted to the compact forms the on-chain verifier (ZKNox ETHFALCON, NIST variant) takes.
//
//   public key   standard: 897 bytes, header 0x09, 512 coefficients of 14 bits
//                on chain: 1,024 bytes = Compact(NTT(h)), 32 big-endian words of 16 x 16 bits
//   signature    standard: detached, header 0x39, 40-byte nonce, compressed s2 (padded to 666)
//                on chain: 1,064 bytes = nonce (40) || Compact(s2), s2 as coefficients mod q
//
// The conversions are ports of ZKNox's _ZKNOX_NTT_Decompress, _ZKNOX_NTTFW_vectorized,
// _ZKNOX_NTT_Compact and _decompress_sig (vendor/ETHFALCON/src), and of the deploy script's
// falconKeyToCompact / falconSigToCompact. They refuse every encoding those refuse.
import { falcon512padded } from '@noble/post-quantum/falcon.js';

export const Q = 12289;
export const N = 512;
export const STANDARD_KEY_LENGTH = 897;
export const COMPACT_KEY_LENGTH = 1024;
export const STANDARD_SIG_LENGTH = 666; // padded
export const COMPACT_SIG_LENGTH = 1064;
export const SEED_LENGTH = 48;

// The forward NTT's twiddles, copied from _ZKNOX_NTTFW_vectorized: 32 words of 16 x 16 bits.
const PSIREV_WORDS = [
  0x16e40c7b04bc29930e25261022510dd61fdb166802d22ae80fcb1be72a3a0001n,
  0x5471c8f1970230116c4139f1e1216602549244324622dce2c4c25c00a4f1d2cn,
  0x270b2bdb222012c50e8023c2254612ee2ad313de0bc623802ceb2c462b6f090fn,
  0x2d2b1dfe28c42f752531299e1f622b68093e24161ce1246e2c191f212fb00c13n,
  0x27d81c1d0cd40b410ca902d9232807dd06a00594014e097a19861218112404ecn,
  0x18ea1ce720a525561a5b00910d830e351f7a260d2e9e0d36218629221bc62193n,
  0x2624056522011fb01c841b2e10b629780220169f0153265d000903fe01e024e7n,
  0x1b030b1500821eff095c116423210f6d1c360895007609ac1687033b215d2c48n,
  0x2bec0b2b26501394164224a112fd01620ec22108030501862bd61c1401ba0961n,
  0x2de0139b0e78258b1fd2126a00f206012a61214e2407001b1c2506601cec03f9n,
  0x268b186a277625fb0bab17860e3e267c2c96213d29ba1c911f4513e0139303ean,
  0x77805622e4e1f10094d1abd200101ed0cb02b4a149d04901ddc2e6d085f2bd8n,
  0x2910067f1dd32a6f0a9014ab134a0e3411552ffe0c4d2f611cca2f900f4b0876n,
  0x5cc1ce22525144b0a550fd527001c4f1114087e1ec324e2233a0fd906990d24n,
  0x2031273824bd2b800c72151f27b3065e0db614d40b3126bf2468207725832352n,
  0x1dc0dcb13290f910608277f01a41a4a00f30bc8029f244923c11bba22b926a2n,
  0x118d237f27f814f9150728ea015e05e818cb29d22a30263d05cb171b04ef0031n,
  0x129207422e57230e0b6d015b2154284a02d300ae069d24400a5f199a1915254fn,
  0x28f424bf27fe07a2267217fe02400f7b22380d6a00da0b5c28ce093910130bd6n,
  0x50d1d801d5b15352e3c171401a20ebc14d5281216f408e9009c253220800f97n,
  0x20302171048717662c4d2b872a850145249a214f0fed2051028c168617d30127n,
  0x14b1181a0f7405502b511bc126061817063a28571c0f17490a842f5910ca0d01n,
  0x2cbe1850220f1090052723b302c50fce081e045810e207a601b9039a2bdf2012n,
  0x1b780efa18e21eb01a932413292e23ce263a247d169629e32fc10e4802ab099bn,
  0x2800133005292f41228c12ac125a13c10313226703f21aa523ca1fb824991b88n,
  0x27b2009724ea0f75171226382e52062b0c662fcd2533052b22f9185a190f02a5n,
  0x10742c320d6e24e52bb0008e19d00d9518892c8c1c7007a42c160dcc2f102fc7n,
  0x1df117bd0cbf21f117b40e1220112e5c2da408fe01f81f8c16fe12ae1a27242cn,
  0x2be71e4915450f14258604a6211717e621342f6e1ab11161128d1a601d4c1e8en,
  0x2c0717252bf022471a3b07b526d92b0314c3201613341f1d2df70879234313d7n,
  0x294101901808135421c61ada191b17f82fc90c7f14561a6807c306a60ded028en,
  0x2b1b03cd1ac62ab207820f27206328102e83013c206d01d417cd0e7e154614dbn,
];

const PSIREV = new Uint16Array(N);
for (let i = 0; i < N; i++) PSIREV[i] = Number((PSIREV_WORDS[i >> 4] >> BigInt((i & 15) * 16)) & 0xffffn);

/** Forward NTT mod q, in place on a copy; same loop as the verifier's. */
export function nttForward(input) {
  const a = Int32Array.from(input);
  let t = N;
  for (let m = 1; m < N; m <<= 1) {
    t >>= 1;
    for (let i = 0; i < m; i++) {
      const s = PSIREV[m + i];
      const j1 = 2 * i * t;
      for (let j = j1; j < j1 + t; j++) {
        const u = a[j];
        const v = (a[j + t] * s) % Q; // < 2^28, exact
        a[j + t] = (u - v + Q) % Q;
        a[j] = (u + v) % Q;
      }
    }
  }
  return a;
}

/** 512 values below 2^16 into 32 big-endian words, value i at bits (i % 16) * 16 of word i / 16. */
export function compact(a) {
  if (a.length !== N) throw new Error('want 512 coefficients');
  const out = new Uint8Array(1024);
  for (let i = 0; i < N; i++) {
    const v = a[i];
    if (!(v >= 0 && v < 65536)) throw new Error('coefficient out of range');
    const at = 32 * (i >> 4) + 31 - 2 * (i & 15);
    out[at] = v & 0xff;
    out[at - 1] = v >> 8;
  }
  return out;
}

/** The 512 14-bit coefficients of a standard public key (after its header byte). */
export function decodePublicKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== STANDARD_KEY_LENGTH || key[0] !== 0x09) {
    throw new Error('Falcon public key: want the standard 897 bytes with header 0x09');
  }
  const x = new Int32Array(N);
  let acc = 0;
  let accLen = 0;
  let u = 0;
  for (let at = 1; u < N; at++) {
    acc = ((acc << 8) | key[at]) & 0xffffff; // at most 21 bits are live
    accLen += 8;
    if (accLen >= 14) {
      accLen -= 14;
      const w = (acc >> accLen) & 0x3fff;
      if (w >= Q) throw new Error('Falcon public key: coefficient not below q');
      x[u++] = w;
    }
  }
  if (acc & ((1 << accLen) - 1)) throw new Error('Falcon public key: non-zero padding bits');
  return x;
}

/**
 * The s2 coefficients (mod q) of a compressed signature polynomial in sig[offset..end), as
 * comp_decode in the NIST reference: no reads past end, |s| <= 2047, no "-0", unused bits zero.
 * Returns the coefficients and the index past the last byte used.
 */
export function decodeS2(sig, offset, end) {
  const x = new Int32Array(N);
  let v = offset;
  let acc = 0;
  let accLen = 0;
  const next = () => {
    if (v >= end) throw new Error('Falcon signature: truncated');
    acc = ((acc << 8) | sig[v++]) & 0xffff;
  };
  for (let u = 0; u < N; u++) {
    next();
    const b = acc >> accLen;
    const s = b & 128;
    let m = b & 127;
    for (;;) {
      if (accLen === 0) {
        next();
        accLen = 8;
      }
      accLen--;
      if ((acc >> accLen) & 1) break;
      m += 128;
      if (m > 2047) throw new Error('Falcon signature: coefficient too big');
    }
    if (s && m === 0) throw new Error('Falcon signature: "-0" is not allowed');
    x[u] = s ? Q - m : m;
  }
  if (acc & ((1 << accLen) - 1)) throw new Error('Falcon signature: non-zero padding bits');
  if (v - offset >= 666) throw new Error('Falcon signature: too long');
  return { s2: x, end: v };
}

/** Standard 897-byte public key -> the verifier's 1,024-byte compact NTT form. */
export function toCompactKey(key) {
  return compact(nttForward(decodePublicKey(key)));
}

/** Standard detached signature (header 0x39, padded or not) -> the verifier's 1,064 bytes. */
export function toCompactSig(sig) {
  if (!(sig instanceof Uint8Array) || sig.length <= 41 || sig.length > STANDARD_SIG_LENGTH || sig[0] !== 0x39) {
    throw new Error('Falcon signature: want a standard detached one (header 0x39, at most 666 bytes)');
  }
  const { s2, end } = decodeS2(sig, 41, sig.length);
  for (let i = end; i < sig.length; i++) if (sig[i] !== 0) throw new Error('Falcon signature: trailing bytes');
  const out = new Uint8Array(COMPACT_SIG_LENGTH);
  out.set(sig.subarray(1, 41));
  out.set(compact(s2), 40);
  return out;
}

/** A new Falcon-512 key pair. `seed` (48 bytes) makes it repeatable; leave it out for a random one. */
export function keygen(seed) {
  const { publicKey, secretKey } = falcon512padded.keygen(seed);
  return { publicKey, secretKey, compactKey: toCompactKey(publicKey) };
}

/** Signs `message` and returns both forms; checks the signature with noble before returning it. */
export function sign(secretKey, publicKey, message) {
  const standard = falcon512padded.sign(message, secretKey);
  if (!falcon512padded.verify(standard, message, publicKey)) throw new Error('Falcon: the new signature does not verify');
  return { standard, compact: toCompactSig(standard) };
}

export const verifyStandard = (sig, message, publicKey) => falcon512padded.verify(sig, message, publicKey);
