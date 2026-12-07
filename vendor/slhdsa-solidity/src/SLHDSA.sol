// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA512} from "./SHA512.sol";

/// @title SLHDSA — FIPS 205 SLH-DSA signature verification, SHA2 parameter sets
/// @notice Verifies stateless hash-based SLH-DSA signatures (FIPS 205) for the six SHA2
///         parameter sets. Each function below names the FIPS 205 algorithm it implements,
///         and `test/proof` proves the pieces equal to a line-by-line transcription of the
///         standard (see PROOF.md for exactly what is proven and what is tested).
///
///         Parameter-set ids (`set`):
///           0 SLH-DSA-SHA2-128s   1 SLH-DSA-SHA2-128f
///           2 SLH-DSA-SHA2-192s   3 SLH-DSA-SHA2-192f
///           4 SLH-DSA-SHA2-256s   5 SLH-DSA-SHA2-256f
///         The SHAKE parameter sets are not supported: every hash would be a Keccak-f[1600]
///         permutation in EVM code, and a verification runs thousands of them, far beyond a
///         transaction's gas. The SHA2 sets ride the SHA-256 precompile.
///
///         Every malformed input — unknown set, wrong key or signature length, context over
///         255 bytes — yields `false`. Nothing here reverts on attacker-controlled input.
library SLHDSA {
    // ── Address types, FIPS 205 §4.2 ────────────────────────────────────────
    uint256 internal constant WOTS_HASH = 0;
    uint256 internal constant WOTS_PK = 1;
    uint256 internal constant TREE = 2;
    uint256 internal constant FORS_TREE = 3;
    uint256 internal constant FORS_ROOTS = 4;

    /// @notice One parameter set, FIPS 205 Table 2. `hp` is h' = h/d; `len` is the WOTS+
    ///         chain count 2n + 3 (lg_w = 4 for every set).
    struct Params {
        uint256 n;
        uint256 h;
        uint256 d;
        uint256 hp;
        uint256 a;
        uint256 k;
        uint256 m;
        uint256 len;
        uint256 sigLen;
        bool wide; // categories 3 and 5: H, T and H_msg use SHA-512 (FIPS 205 §11.2.2)
    }

    /// @dev The working memory of one verification.
    struct Ctx {
        uint256 n;
        uint256 mask; // keeps the top n bytes of a word
        bool wide;
        uint256 b256; // SHA-256 input: PK.seed ‖ zeros (64 − n) ‖ ADRSc ‖ message
        uint256 b512; // SHA-512 tail input after the precompressed seed block: ADRSc ‖ message
        uint256 kt; // SHA-512 round constants
        uint256 w; // SHA-512 message schedule
        uint256 mid; // SHA-512 state after PK.seed ‖ zeros (128 − n)
        uint256 st; // SHA-512 working state
        uint256 pad; // SHA-512 tail blocks
        uint256 out; // a hash output
    }

    /// @notice FIPS 205 Table 2, SHA2 rows. `ok` is false for an unknown id.
    function params(uint256 set) internal pure returns (bool ok, Params memory p) {
        if (set == 0) p = Params(16, 63, 7, 9, 12, 14, 30, 35, 7856, false);
        else if (set == 1) p = Params(16, 66, 22, 3, 6, 33, 34, 35, 17088, false);
        else if (set == 2) p = Params(24, 63, 7, 9, 14, 17, 39, 51, 16224, true);
        else if (set == 3) p = Params(24, 66, 22, 3, 8, 33, 42, 51, 35664, true);
        else if (set == 4) p = Params(32, 64, 8, 8, 14, 22, 47, 67, 29792, true);
        else if (set == 5) p = Params(32, 68, 17, 4, 9, 35, 49, 67, 49856, true);
        else return (false, p);
        ok = true;
    }

    // ── Entry points ────────────────────────────────────────────────────────

    /// @notice FIPS 205 Algorithm 24, slh_verify, with an empty context string.
    function verify(uint256 set, bytes memory pk, bytes memory message, bytes memory sig)
        internal
        view
        returns (bool)
    {
        return verifyWithContext(set, pk, "", message, sig);
    }

    /// @notice FIPS 205 Algorithm 24, slh_verify (pure SLH-DSA): M′ = 0x00 ‖ |ctx| ‖ ctx ‖ M.
    function verifyWithContext(uint256 set, bytes memory pk, bytes memory ctx, bytes memory message, bytes memory sig)
        internal
        view
        returns (bool)
    {
        if (ctx.length > 255) return false;
        return verifyInternal(set, pk, abi.encodePacked(uint8(0), uint8(ctx.length), ctx, message), sig);
    }

    /// @notice FIPS 205 Algorithm 20, slh_verify_internal.
    function verifyInternal(uint256 set, bytes memory pk, bytes memory mPrime, bytes memory sig)
        internal
        view
        returns (bool)
    {
        (bool ok, Params memory p) = params(set);
        if (!ok || pk.length != 2 * p.n || sig.length != p.sigLen) return false;

        Ctx memory c = context(p, pk);
        uint256 sigPtr;
        uint256 pkPtr;
        assembly ("memory-safe") {
            sigPtr := add(sig, 0x20)
            pkPtr := add(pk, 0x20)
        }

        // digest ← H_msg(R, PK.seed, PK.root, M), then split it (lines 6–11).
        uint256 dig = hMsg(c, p, sigPtr, pkPtr, mPrime);
        (uint256 idxTree, uint256 idxLeaf) = digestIndices(p, dig);

        // PK_FORS ← fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS) (lines 12–15).
        uint256 adrs = setKeyPairAddress(setTypeAndClear(setTreeAddress(0, idxTree), FORS_TREE), idxLeaf);
        uint256 pkFors = forsPkFromSig(c, p, sigPtr + p.n, dig, adrs);

        // return ht_verify(PK_FORS, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root) (line 16).
        uint256 htPtr = sigPtr + p.n + p.k * (p.a + 1) * p.n;
        return htVerify(c, p, pkFors, htPtr, idxTree, idxLeaf) == _read(pkPtr + p.n, c.mask);
    }

    // ── Addresses, FIPS 205 §4.2 and §11.2 ──────────────────────────────────
    // An ADRS is a 32-byte word: layer (4) ‖ tree address (12) ‖ type (4) ‖ word 1 (4,
    // key pair) ‖ word 2 (4, chain / tree height) ‖ word 3 (4, hash / tree index).

    function setLayerAddress(uint256 adrs, uint256 l) internal pure returns (uint256) {
        return (adrs & ~(uint256(0xffffffff) << 224)) | ((l & 0xffffffff) << 224);
    }

    function setTreeAddress(uint256 adrs, uint256 t) internal pure returns (uint256) {
        return (adrs & ~(((uint256(1) << 96) - 1) << 128)) | ((t & ((uint256(1) << 96) - 1)) << 128);
    }

    function setTypeAndClear(uint256 adrs, uint256 y) internal pure returns (uint256) {
        return (adrs & ~((uint256(1) << 128) - 1)) | ((y & 0xffffffff) << 96);
    }

    function setKeyPairAddress(uint256 adrs, uint256 i) internal pure returns (uint256) {
        return (adrs & ~(uint256(0xffffffff) << 64)) | ((i & 0xffffffff) << 64);
    }

    /// @notice setChainAddress and setTreeHeight write the same word.
    function setWord2(uint256 adrs, uint256 i) internal pure returns (uint256) {
        return (adrs & ~(uint256(0xffffffff) << 32)) | ((i & 0xffffffff) << 32);
    }

    /// @notice setHashAddress and setTreeIndex write the same word.
    function setWord3(uint256 adrs, uint256 i) internal pure returns (uint256) {
        return (adrs & ~uint256(0xffffffff)) | (i & 0xffffffff);
    }

    function getKeyPairAddress(uint256 adrs) internal pure returns (uint256) {
        return (adrs >> 64) & 0xffffffff;
    }

    function getTreeIndex(uint256 adrs) internal pure returns (uint256) {
        return adrs & 0xffffffff;
    }

    /// @notice FIPS 205 §11.2: the 22-byte compressed address ADRSc, left-aligned in a word:
    ///         ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖ ADRS[20:32].
    function compress(uint256 adrs) internal pure returns (uint256) {
        return (((adrs >> 224) & 0xff) << 248) | (((adrs >> 128) & 0xffffffffffffffff) << 184)
            | (((adrs >> 96) & 0xff) << 176) | ((adrs & ((uint256(1) << 96) - 1)) << 80);
    }

    // ── Digest handling, FIPS 205 Algorithm 20 lines 7–11 and Algorithm 4 ────

    /// @notice Lines 8–11: idx_tree and idx_leaf from the digest at memory `dig`.
    function digestIndices(Params memory p, uint256 dig) internal pure returns (uint256 idxTree, uint256 idxLeaf) {
        uint256 mdLen = (p.k * p.a + 7) / 8;
        uint256 treeBits = p.h - p.hp;
        uint256 treeLen = (treeBits + 7) / 8;
        uint256 leafLen = (p.hp + 7) / 8;
        assembly ("memory-safe") {
            idxTree := shr(sub(256, shl(3, treeLen)), mload(add(dig, mdLen)))
            idxLeaf := shr(sub(256, shl(3, leafLen)), mload(add(dig, add(mdLen, treeLen))))
        }
        if (treeBits < 256) idxTree &= (uint256(1) << treeBits) - 1;
        idxLeaf &= (uint256(1) << p.hp) - 1;
    }

    /// @notice Algorithm 4, base_2b(X, b, out_len): the `i`-th b-bit digit of the byte string
    ///         at memory `x`, big-endian, for b ≤ 16.
    function base2b(uint256 x, uint256 b, uint256 i) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let bit := mul(i, b) // the digit occupies bits [bit, bit + b) counting from the top
            let word := mload(add(x, shr(3, bit)))
            r := and(shr(sub(256, add(and(bit, 7), b)), word), sub(shl(b, 1), 1))
        }
    }

    /// @notice Algorithm 8 lines 1–7: the len = 2n + 3 base-16 digits signed by WOTS+ for the
    ///         n-byte message `m` (left-aligned in a word): its nibbles, then the checksum's.
    function wotsDigit(uint256 m, uint256 n, uint256 i) internal pure returns (uint256) {
        if (i < 2 * n) return (m >> (252 - 4 * i)) & 15;
        uint256 csum;
        for (uint256 j = 0; j < 2 * n; ++j) {
            csum += 15 - ((m >> (252 - 4 * j)) & 15);
        }
        // csum ← csum ≪ 4, then base_2b(toByte(csum, 2), 4, 3).
        return ((csum << 4) >> (12 - 4 * (i - 2 * n))) & 15;
    }

    // ── Hash functions, FIPS 205 §11.2.1 (n = 16) and §11.2.2 (n = 24, 32) ──

    function context(Params memory p, bytes memory pk) internal pure returns (Ctx memory c) {
        c.n = p.n;
        c.mask = ~(type(uint256).max >> (8 * p.n));
        c.wide = p.wide;
        uint256 seed;
        assembly ("memory-safe") {
            seed := mload(add(pk, 0x20))
        }
        seed &= c.mask;
        uint256 b256;
        uint256 b512;
        uint256 w;
        uint256 mid;
        uint256 st;
        uint256 pad;
        uint256 out;
        assembly ("memory-safe") {
            let base := mload(0x40)
            b256 := base // 64 + 22 + 67·32 + slack
            b512 := add(base, 0x980)
            w := add(b512, 0x980) // 80 words
            mid := add(w, 0xa00)
            st := add(mid, 0x100)
            pad := add(st, 0x100) // 256 bytes
            out := add(pad, 0x100) // 64 bytes + slack
            mstore(0x40, add(out, 0x80))
            // PK.seed ‖ toByte(0, 64 − n): the seed is masked, so the word after it is the
            // only other one to clear.
            mstore(b256, seed)
            mstore(add(b256, 0x20), 0)
        }
        c.b256 = b256;
        c.b512 = b512;
        c.w = w;
        c.mid = mid;
        c.st = st;
        c.pad = pad;
        c.out = out;
        if (p.wide) {
            bytes memory kt = SHA512.K;
            uint256 ktp;
            assembly ("memory-safe") {
                ktp := add(kt, 0x20)
                // PK.seed ‖ toByte(0, 128 − n), compressed once from the initial state.
                for { let i := 0 } lt(i, 128) { i := add(i, 32) } { mstore(add(pad, i), 0) }
                mstore(pad, seed)
            }
            c.kt = ktp;
            SHA512.initState(mid);
            SHA512.compress(mid, pad, ktp, w);
        }
    }

    /// @dev Reserve `size` bytes of memory and return their address.
    function _alloc(uint256 size) private pure returns (uint256 ptr) {
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, size))
        }
    }

    /// @dev The n-byte value at memory `p`, left-aligned.
    function _read(uint256 p, uint256 mask) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := and(mload(p), mask)
        }
    }

    function _sha256(Ctx memory c, uint256 ptr, uint256 len) internal view returns (uint256 r) {
        uint256 out = c.out;
        uint256 mask = c.mask;
        assembly ("memory-safe") {
            if iszero(staticcall(gas(), 2, ptr, len, out, 0x20)) { revert(0, 0) }
            r := and(mload(out), mask)
        }
    }

    /// @dev Trunc_n(SHA-512(PK.seed ‖ toByte(0, 128 − n) ‖ data)), resuming from the
    ///      precompressed seed block.
    function sha512Tail(Ctx memory c, uint256 data, uint256 len) internal pure returns (uint256 r) {
        uint256 st = c.st;
        uint256 mid = c.mid;
        assembly ("memory-safe") {
            mcopy(st, mid, 0x100)
        }
        SHA512.finish(st, data, len, 128, c.kt, c.w, c.pad);
        assembly ("memory-safe") {
            r := or(or(shl(192, mload(st)), shl(128, mload(add(st, 0x20)))), or(shl(64, mload(add(st, 0x40))), mload(add(st, 0x60))))
        }
        r &= c.mask;
    }

    /// @notice F(PK.seed, ADRS, M1) = Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRSc ‖ M1)),
    ///         in every SHA2 parameter set.
    function F(Ctx memory c, uint256 adrs, uint256 m1) internal view returns (uint256) {
        uint256 b = c.b256;
        uint256 ac = compress(adrs);
        assembly ("memory-safe") {
            mstore(add(b, 64), ac)
            mstore(add(b, 86), m1)
        }
        return _sha256(c, b, 86 + c.n);
    }

    /// @notice H(PK.seed, ADRS, M2) with M2 = l ‖ r: SHA-256 for n = 16, SHA-512 otherwise.
    function H(Ctx memory c, uint256 adrs, uint256 l, uint256 r) internal view returns (uint256) {
        uint256 n = c.n;
        uint256 ac = compress(adrs);
        if (!c.wide) {
            uint256 b = c.b256;
            assembly ("memory-safe") {
                mstore(add(b, 64), ac)
                mstore(add(b, 86), l)
                mstore(add(add(b, 86), n), r)
            }
            return _sha256(c, b, 86 + 2 * n);
        }
        uint256 d = c.b512;
        assembly ("memory-safe") {
            mstore(d, ac)
            mstore(add(d, 22), l)
            mstore(add(add(d, 22), n), r)
        }
        return sha512Tail(c, d, 22 + 2 * n);
    }

    /// @notice T_ℓ(PK.seed, ADRS, Mℓ) for the `cnt` n-byte values packed at memory `src`.
    function T(Ctx memory c, uint256 adrs, uint256 src, uint256 cnt) internal view returns (uint256) {
        uint256 len = cnt * c.n;
        uint256 ac = compress(adrs);
        if (!c.wide) {
            uint256 b = c.b256;
            assembly ("memory-safe") {
                mstore(add(b, 64), ac)
                mcopy(add(b, 86), src, len)
            }
            return _sha256(c, b, 86 + len);
        }
        uint256 d = c.b512;
        assembly ("memory-safe") {
            mstore(d, ac)
            mcopy(add(d, 22), src, len)
        }
        return sha512Tail(c, d, 22 + len);
    }

    /// @notice H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-x(R ‖ PK.seed ‖ SHA-x(R ‖ PK.seed ‖ PK.root ‖ M), m),
    ///         x = 256 for n = 16 and 512 otherwise. Returns a pointer to the m-byte digest.
    function hMsg(Ctx memory c, Params memory p, uint256 sigPtr, uint256 pkPtr, bytes memory mPrime)
        private
        view
        returns (uint256 dig)
    {
        uint256 n = p.n;
        uint256 mLen = mPrime.length;
        uint256 t;
        uint256 mp;
        assembly ("memory-safe") {
            mp := add(mPrime, 0x20)
            t := mload(0x40)
            dig := add(t, add(add(mul(3, n), mLen), 0x80))
            mstore(0x40, add(dig, 0xc0))
            mcopy(t, sigPtr, n) // R
            mcopy(add(t, n), pkPtr, shl(1, n)) // PK.seed ‖ PK.root
            mcopy(add(t, mul(3, n)), mp, mLen) // M
        }
        if (!p.wide) {
            uint256 inner;
            assembly ("memory-safe") {
                if iszero(staticcall(gas(), 2, t, add(mul(3, n), mLen), t, 0x20)) { revert(0, 0) }
                inner := mload(t) // all 32 bytes: the MGF1 seed takes the whole SHA-256 output
            }
            for (uint256 i = 0; 32 * i < p.m; ++i) {
                assembly ("memory-safe") {
                    mcopy(t, sigPtr, n) // R
                    mcopy(add(t, n), pkPtr, n) // PK.seed
                    mstore(add(t, shl(1, n)), inner)
                    mstore(add(t, add(shl(1, n), 32)), shl(224, i))
                    if iszero(staticcall(gas(), 2, t, add(shl(1, n), 36), add(dig, shl(5, i)), 0x20)) { revert(0, 0) }
                }
            }
            return dig;
        }
        // SHA-512 of R ‖ PK.seed ‖ PK.root ‖ M, from the initial state.
        uint256 st = c.st;
        SHA512.initState(st);
        SHA512.finish(st, t, 3 * n + mLen, 0, c.kt, c.w, c.pad);
        uint256 innerPtr = c.out;
        SHA512.store(st, innerPtr);
        for (uint256 i = 0; 64 * i < p.m; ++i) {
            assembly ("memory-safe") {
                mcopy(t, sigPtr, n)
                mcopy(add(t, n), pkPtr, n)
                mcopy(add(t, shl(1, n)), innerPtr, 64)
                mstore(add(t, add(shl(1, n), 64)), shl(224, i))
            }
            SHA512.initState(st);
            SHA512.finish(st, t, 2 * n + 68, 0, c.kt, c.w, c.pad);
            SHA512.store(st, dig + 64 * i);
        }
    }

    // ── FORS, FIPS 205 Algorithm 17 ─────────────────────────────────────────

    /// @notice fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS). `md` is the digest prefix at `dig`.
    function forsPkFromSig(Ctx memory c, Params memory p, uint256 sigFors, uint256 dig, uint256 adrs)
        private
        view
        returns (uint256)
    {
        uint256 n = p.n;
        uint256 roots = _alloc(p.k * n + 32);
        for (uint256 i = 0; i < p.k; ++i) {
            uint256 idx = base2b(dig, p.a, i);
            uint256 at = sigFors + i * (p.a + 1) * n;
            // sk ← SIG_FORS.getSK(i); node[0] ← F(PK.seed, ADRS, sk)
            adrs = setWord3(setWord2(adrs, 0), (i << p.a) + idx);
            uint256 node = F(c, adrs, _read(at, c.mask));
            // auth ← SIG_FORS.getAUTH(i); climb a levels.
            for (uint256 j = 0; j < p.a; ++j) {
                uint256 auth = _read(at + (j + 1) * n, c.mask);
                adrs = setWord2(adrs, j + 1);
                if ((idx >> j) & 1 == 0) {
                    adrs = setWord3(adrs, getTreeIndex(adrs) / 2);
                    node = H(c, adrs, node, auth);
                } else {
                    adrs = setWord3(adrs, (getTreeIndex(adrs) - 1) / 2);
                    node = H(c, adrs, auth, node);
                }
            }
            assembly ("memory-safe") {
                mstore(add(roots, mul(i, n)), node)
            }
        }
        // forspkADRS: FORS_ROOTS, same key pair.
        uint256 pkAdrs = setKeyPairAddress(setTypeAndClear(adrs, FORS_ROOTS), getKeyPairAddress(adrs));
        return T(c, pkAdrs, roots, p.k);
    }

    // ── WOTS+, XMSS and the hypertree, FIPS 205 Algorithms 5, 8, 11 and 13 ────

    /// @notice chain(X, i, s, PK.seed, ADRS), Algorithm 5.
    function chain(Ctx memory c, uint256 x, uint256 i, uint256 s, uint256 adrs) internal view returns (uint256) {
        for (uint256 j = i; j < i + s; ++j) {
            x = F(c, setWord3(adrs, j), x);
        }
        return x;
    }

    /// @notice wots_pkFromSig(sig, M, PK.seed, ADRS), Algorithm 8.
    function wotsPkFromSig(Ctx memory c, Params memory p, uint256 sigPtr, uint256 m, uint256 adrs)
        private
        view
        returns (uint256)
    {
        uint256 n = p.n;
        uint256 tmp = _alloc(p.len * n + 32);
        for (uint256 i = 0; i < p.len; ++i) {
            uint256 digit = wotsDigit(m, n, i);
            uint256 v = chain(c, _read(sigPtr + i * n, c.mask), digit, 15 - digit, setWord2(adrs, i));
            assembly ("memory-safe") {
                mstore(add(tmp, mul(i, n)), v)
            }
        }
        uint256 pkAdrs = setKeyPairAddress(setTypeAndClear(adrs, WOTS_PK), getKeyPairAddress(adrs));
        return T(c, pkAdrs, tmp, p.len);
    }

    /// @notice xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS), Algorithm 11.
    function xmssPkFromSig(Ctx memory c, Params memory p, uint256 idx, uint256 sigPtr, uint256 m, uint256 adrs)
        private
        view
        returns (uint256 node)
    {
        adrs = setKeyPairAddress(setTypeAndClear(adrs, WOTS_HASH), idx);
        node = wotsPkFromSig(c, p, sigPtr, m, adrs);
        adrs = setWord3(setTypeAndClear(adrs, TREE), idx);
        uint256 authPtr = sigPtr + p.len * p.n;
        for (uint256 k = 0; k < p.hp; ++k) {
            uint256 auth = _read(authPtr + k * p.n, c.mask);
            adrs = setWord2(adrs, k + 1);
            if ((idx >> k) & 1 == 0) {
                adrs = setWord3(adrs, getTreeIndex(adrs) / 2);
                node = H(c, adrs, node, auth);
            } else {
                adrs = setWord3(adrs, (getTreeIndex(adrs) - 1) / 2);
                node = H(c, adrs, auth, node);
            }
        }
    }

    /// @notice ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root), Algorithm 13,
    ///         returning the computed root for the caller to compare.
    function htVerify(Ctx memory c, Params memory p, uint256 m, uint256 htPtr, uint256 idxTree, uint256 idxLeaf)
        private
        view
        returns (uint256 node)
    {
        uint256 xmssLen = (p.len + p.hp) * p.n;
        uint256 adrs = setTreeAddress(0, idxTree);
        node = xmssPkFromSig(c, p, idxLeaf, htPtr, m, adrs);
        for (uint256 j = 1; j < p.d; ++j) {
            idxLeaf = idxTree & ((uint256(1) << p.hp) - 1);
            idxTree = idxTree >> p.hp;
            adrs = setTreeAddress(setLayerAddress(adrs, j), idxTree);
            node = xmssPkFromSig(c, p, idxLeaf, htPtr + j * xmssLen, node, adrs);
        }
    }
}
