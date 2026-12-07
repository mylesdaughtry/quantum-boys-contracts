// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SHA512 — FIPS 180-4 SHA-512, in memory, with a resumable state
/// @notice The EVM has a SHA-256 precompile but no SHA-512, and SLH-DSA's category 3 and 5
///         parameter sets hash with SHA-512 (FIPS 205, §11.2.2). This library is a direct
///         implementation of FIPS 180-4 §6.4 over memory, plus the one thing a precompile
///         could not offer: a state that can be saved after a block and resumed. SLH-DSA
///         prefixes every H and T call with the same 128-byte block (PK.seed padded with
///         zeros), so that block is compressed once per verification and every call starts
///         from the saved state instead.
/// @dev    Memory layout: a "state" is 8 words (one 64-bit value per word, big-endian order
///         of FIPS 180-4's H0..H7). Every function takes a scratch area `w` of 80 words for
///         the message schedule and a pointer `k` to the 80 round constants as packed
///         big-endian 8-byte values (see `constants`).
library SHA512 {
    uint256 private constant M64 = 0xffffffffffffffff;

    /// @notice The 80 round constants K0..K79 (FIPS 180-4 §4.2.3), packed 8 bytes each.
    bytes internal constant K =
        hex"428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118d807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e272be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c652de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e7027b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353ba2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b819a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532bca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed17806f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817";

    /// @notice FIPS 180-4 §5.3.5: the initial hash value H(0).
    function initState(uint256 st) internal pure {
        assembly ("memory-safe") {
            mstore(st, 0x6a09e667f3bcc908)
            mstore(add(st, 0x20), 0xbb67ae8584caa73b)
            mstore(add(st, 0x40), 0x3c6ef372fe94f82b)
            mstore(add(st, 0x60), 0xa54ff53a5f1d36f1)
            mstore(add(st, 0x80), 0x510e527fade682d1)
            mstore(add(st, 0xa0), 0x9b05688c2b3e6c1f)
            mstore(add(st, 0xc0), 0x1f83d9abfb41bd6b)
            mstore(add(st, 0xe0), 0x5be0cd19137e2179)
        }
    }

    /// @notice FIPS 180-4 §6.4.2: process one 128-byte block at `blk` into the state at `st`,
    ///         with `k` the packed round constants and `w` an 80-word schedule scratch area.
    /// @dev    A plain loop on purpose: unrolling the rounds made the IR pipeline spill the
    ///         working variables to memory and cost roughly 100× more gas.
    function compress(uint256 st, uint256 blk, uint256 k, uint256 w) internal pure {
        assembly ("memory-safe") {
            function rotr(x, n) -> r {
                r := or(shr(n, x), and(shl(sub(64, n), x), 0xffffffffffffffff))
            }
            // 1. The message schedule W0..W79.
            for { let t := 0 } lt(t, 16) { t := add(t, 1) } {
                mstore(add(w, shl(5, t)), shr(192, mload(add(blk, shl(3, t)))))
            }
            for { let t := 16 } lt(t, 80) { t := add(t, 1) } {
                let x15 := mload(add(w, shl(5, sub(t, 15))))
                let x2 := mload(add(w, shl(5, sub(t, 2))))
                let s0 := xor(xor(rotr(x15, 1), rotr(x15, 8)), shr(7, x15))
                let s1 := xor(xor(rotr(x2, 19), rotr(x2, 61)), shr(6, x2))
                mstore(
                    add(w, shl(5, t)),
                    and(
                        add(add(add(mload(add(w, shl(5, sub(t, 16)))), s0), mload(add(w, shl(5, sub(t, 7))))), s1),
                        0xffffffffffffffff
                    )
                )
            }
            // 2. The working variables.
            let a := mload(st)
            let b := mload(add(st, 0x20))
            let c := mload(add(st, 0x40))
            let d := mload(add(st, 0x60))
            let e := mload(add(st, 0x80))
            let f := mload(add(st, 0xa0))
            let g := mload(add(st, 0xc0))
            let h := mload(add(st, 0xe0))
            // 3. Eighty rounds.
            for { let t := 0 } lt(t, 80) { t := add(t, 1) } {
                let S1 := xor(xor(rotr(e, 14), rotr(e, 18)), rotr(e, 41))
                let ch := xor(and(e, f), and(not(e), g))
                let t1 := add(add(add(add(h, S1), ch), shr(192, mload(add(k, shl(3, t))))), mload(add(w, shl(5, t))))
                let S0 := xor(xor(rotr(a, 28), rotr(a, 34)), rotr(a, 39))
                let maj := xor(xor(and(a, b), and(a, c)), and(b, c))
                h := g
                g := f
                f := e
                e := and(add(d, t1), 0xffffffffffffffff)
                d := c
                c := b
                b := a
                a := and(add(t1, add(S0, maj)), 0xffffffffffffffff)
            }
            // 4. The intermediate hash value. The schedule is no longer needed, so its first
            //    eight words hold a..h while they are added in; that keeps few values live.
            mstore(w, a)
            mstore(add(w, 0x20), b)
            mstore(add(w, 0x40), c)
            mstore(add(w, 0x60), d)
            mstore(add(w, 0x80), e)
            mstore(add(w, 0xa0), f)
            mstore(add(w, 0xc0), g)
            mstore(add(w, 0xe0), h)
            for { let i := 0 } lt(i, 0x100) { i := add(i, 0x20) } {
                mstore(add(st, i), and(add(mload(add(st, i)), mload(add(w, i))), 0xffffffffffffffff))
            }
        }
    }

    /// @notice Finish a hash: absorb `len` bytes at `data` into the state at `st`, which has
    ///         already absorbed `prior` bytes (a multiple of 128), then pad (FIPS 180-4 §5.1.2)
    ///         and compress the last block(s). `pad` is a 256-byte scratch area for the tail.
    ///         The state at `st` is overwritten with the final hash value.
    function finish(uint256 st, uint256 data, uint256 len, uint256 prior, uint256 k, uint256 w, uint256 pad)
        internal
        pure
    {
        uint256 full = len & ~uint256(127);
        for (uint256 off = 0; off < full; off += 128) {
            compress(st, data + off, k, w);
        }
        uint256 rest = len - full;
        uint256 blocks;
        assembly ("memory-safe") {
            // Zero the two possible tail blocks, copy the remainder, append 0x80 and the
            // 128-bit big-endian bit length (the high 64 bits are always zero here).
            // The length goes in first: its 32-byte store also zeroes the 16 bytes before it,
            // which the message tail may occupy and must then overwrite.
            for { let i := 0 } lt(i, 256) { i := add(i, 32) } { mstore(add(pad, i), 0) }
            blocks := 1
            if gt(add(rest, 17), 128) { blocks := 2 }
            mstore(add(pad, sub(shl(7, blocks), 32)), shl(3, add(prior, len)))
            mcopy(pad, add(data, full), rest)
            mstore8(add(pad, rest), 0x80)
        }
        compress(st, pad, k, w);
        if (blocks == 2) compress(st, pad + 128, k, w);
    }

    /// @notice Write the 64-byte digest held in the state at `st` to `out`.
    function store(uint256 st, uint256 out) internal pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                mstore(add(out, shl(3, i)), shl(192, mload(add(st, shl(5, i)))))
            }
        }
    }

    /// @notice SHA-512 of a byte string — a convenience wrapper that allocates its own
    ///         scratch, for tests and one-off use.
    function hash(bytes memory data) internal pure returns (bytes memory out) {
        bytes memory kt = K;
        out = new bytes(64);
        uint256 st;
        uint256 w;
        uint256 pad;
        assembly ("memory-safe") {
            st := mload(0x40)
            w := add(st, 0x100)
            pad := add(w, 0xa00)
            mstore(0x40, add(pad, 0x120))
        }
        uint256 k;
        uint256 d;
        uint256 o;
        assembly ("memory-safe") {
            k := add(kt, 0x20)
            d := add(data, 0x20)
            o := add(out, 0x20)
        }
        initState(st);
        finish(st, d, data.length, 0, k, w, pad);
        // `store` writes 8 bytes per word; the last mstore spills 24 bytes past the digest,
        // into memory this function allocated after `out`, so it is harmless.
        store(st, o);
        assembly ("memory-safe") {
            mstore(out, 64)
        }
    }
}
