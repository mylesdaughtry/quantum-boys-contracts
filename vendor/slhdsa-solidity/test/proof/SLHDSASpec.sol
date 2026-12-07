// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SLHDSASpec — FIPS 205 transcribed line by line, for the equivalence proofs
/// @notice Not for use: no assembly, no optimisation, byte strings everywhere, each function
///         numbered after the FIPS 205 algorithm or section it copies. test/proof proves the
///         pieces of src/SLHDSA.sol equal to these for every input. Where FIPS 205 manipulates
///         an integer without bound (Algorithm 4's `total`), the transcription keeps the low
///         256 bits, which is exact for every b ≤ 16 the standard uses.
library SLHDSASpec {
    // ── §2.3 toInt / toByte ─────────────────────────────────────────────────

    /// Algorithm 1, toInt(X, n).
    function toInt(bytes memory x, uint256 n) internal pure returns (uint256 total) {
        for (uint256 i = 0; i < n; ++i) {
            total = (total << 8) + uint8(x[i]);
        }
    }

    /// Algorithm 2, toByte(x, n).
    function toByte(uint256 x, uint256 n) internal pure returns (bytes memory s) {
        s = new bytes(n);
        uint256 total = x;
        for (uint256 i = 0; i < n; ++i) {
            s[n - 1 - i] = bytes1(uint8(total & 0xff));
            total >>= 8;
        }
    }

    function slice(bytes memory x, uint256 from, uint256 to) internal pure returns (bytes memory r) {
        r = new bytes(to - from);
        for (uint256 i = from; i < to; ++i) r[i - from] = x[i];
    }

    function write(bytes memory x, uint256 at, bytes memory v) internal pure {
        for (uint256 i = 0; i < v.length; ++i) x[at + i] = v[i];
    }

    // ── Algorithm 4, base_2b ────────────────────────────────────────────────

    function base2b(bytes memory x, uint256 b, uint256 outLen) internal pure returns (uint256[] memory baseb) {
        uint256 inIdx = 0;
        uint256 bits = 0;
        uint256 total = 0;
        baseb = new uint256[](outLen);
        for (uint256 out = 0; out < outLen; ++out) {
            while (bits < b) {
                total = (total << 8) + uint8(x[inIdx]);
                inIdx += 1;
                bits += 8;
            }
            bits -= b;
            baseb[out] = (total >> bits) % (uint256(1) << b);
        }
    }

    // ── §4.2–4.3 ADRS, 32 bytes, and its member functions (Table 1) ─────────

    function setLayerAddress(bytes memory adrs, uint256 l) internal pure {
        write(adrs, 0, toByte(l, 4));
    }

    function setTreeAddress(bytes memory adrs, uint256 t) internal pure {
        write(adrs, 4, toByte(t, 12));
    }

    function setTypeAndClear(bytes memory adrs, uint256 y) internal pure {
        write(adrs, 16, toByte(y, 4));
        write(adrs, 20, toByte(0, 12));
    }

    function setKeyPairAddress(bytes memory adrs, uint256 i) internal pure {
        write(adrs, 20, toByte(i, 4));
    }

    function setChainAddress(bytes memory adrs, uint256 i) internal pure {
        write(adrs, 24, toByte(i, 4));
    }

    function setTreeHeight(bytes memory adrs, uint256 z) internal pure {
        write(adrs, 24, toByte(z, 4));
    }

    function setHashAddress(bytes memory adrs, uint256 i) internal pure {
        write(adrs, 28, toByte(i, 4));
    }

    function setTreeIndex(bytes memory adrs, uint256 i) internal pure {
        write(adrs, 28, toByte(i, 4));
    }

    function getKeyPairAddress(bytes memory adrs) internal pure returns (uint256) {
        return toInt(slice(adrs, 20, 24), 4);
    }

    function getTreeIndex(bytes memory adrs) internal pure returns (uint256) {
        return toInt(slice(adrs, 28, 32), 4);
    }

    /// §11.2: ADRSc = ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖ ADRS[20:32].
    function compressed(bytes memory adrs) internal pure returns (bytes memory) {
        return abi.encodePacked(slice(adrs, 3, 4), slice(adrs, 8, 16), slice(adrs, 19, 20), slice(adrs, 20, 32));
    }

    // ── §11.2.1 (n = 16): F, H and T over SHA-256 ───────────────────────────

    function trunc(bytes32 x, uint256 n) internal pure returns (bytes memory) {
        return slice(abi.encodePacked(x), 0, n);
    }

    function F(bytes memory seed, bytes memory adrs, bytes memory m1) internal pure returns (bytes memory) {
        return trunc(sha256(abi.encodePacked(seed, toByte(0, 64 - seed.length), compressed(adrs), m1)), seed.length);
    }

    /// H and T_ℓ for n = 16 (SHA-256). For n = 24, 32 they use SHA-512 with a 128-byte block.
    function HT256(bytes memory seed, bytes memory adrs, bytes memory m) internal pure returns (bytes memory) {
        return trunc(sha256(abi.encodePacked(seed, toByte(0, 64 - seed.length), compressed(adrs), m)), seed.length);
    }

    // ── Algorithm 5, chain ──────────────────────────────────────────────────

    function chain(bytes memory x, uint256 i, uint256 s, bytes memory seed, bytes memory adrs)
        internal
        pure
        returns (bytes memory tmp)
    {
        tmp = x;
        for (uint256 j = i; j < i + s; ++j) {
            setHashAddress(adrs, j);
            tmp = F(seed, adrs, tmp);
        }
    }

    // ── Algorithm 8 lines 1–7: the WOTS+ digits of an n-byte message ────────

    function wotsDigits(bytes memory m) internal pure returns (uint256[] memory digits) {
        uint256 n = m.length;
        uint256 len1 = 2 * n; // §5: len1 = ⌈8n / lg_w⌉, lg_w = 4
        uint256 len2 = 3; // ⌊log2(len1 (w − 1)) / lg_w⌋ + 1 = 3 for every n here
        uint256[] memory msg = base2b(m, 4, len1);
        uint256 csum = 0;
        for (uint256 i = 0; i < len1; ++i) {
            csum = csum + 15 - msg[i];
        }
        csum = csum << ((8 - ((len2 * 4) % 8)) % 8);
        uint256[] memory tail = base2b(toByte(csum, (len2 * 4 + 7) / 8), 4, len2);
        digits = new uint256[](len1 + len2);
        for (uint256 i = 0; i < len1; ++i) digits[i] = msg[i];
        for (uint256 i = 0; i < len2; ++i) digits[len1 + i] = tail[i];
    }

    // ── Algorithm 20 lines 7–11: splitting the digest ───────────────────────

    function digestIndices(bytes memory digest, uint256 k, uint256 a, uint256 h, uint256 d)
        internal
        pure
        returns (bytes memory md, uint256 idxTree, uint256 idxLeaf)
    {
        uint256 mdLen = (k * a + 7) / 8;
        uint256 treeLen = (h - h / d + 7) / 8;
        uint256 leafLen = (h + 8 * d - 1) / (8 * d);
        md = slice(digest, 0, mdLen);
        bytes memory tmpIdxTree = slice(digest, mdLen, mdLen + treeLen);
        bytes memory tmpIdxLeaf = slice(digest, mdLen + treeLen, mdLen + treeLen + leafLen);
        idxTree = toInt(tmpIdxTree, treeLen) % (uint256(1) << (h - h / d));
        idxLeaf = toInt(tmpIdxLeaf, leafLen) % (uint256(1) << (h / d));
    }
}
