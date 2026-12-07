// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SLHDSA} from "../../src/SLHDSA.sol";
import {SLHDSASpec as Spec} from "./SLHDSASpec.sol";

/// Symbolic equivalence of src/SLHDSA.sol's building blocks with the line-by-line FIPS
/// 205 transcription in SLHDSASpec.sol. Every `check_` function is proved by halmos for ALL
/// values of its arguments (see PROOF.md for the run and exactly what is and is not covered):
///
///     halmos --match-contract SLHDSAEquivalence --loop 36
///
/// Each one is also an ordinary fuzz test under `forge test`.
contract SLHDSAEquivalence is Test {
    // ── ADRS: the word encoding equals the 32-byte array of §4.2 ────────────

    function _bytes(uint256 adrs) internal pure returns (bytes memory) {
        return abi.encodePacked(adrs);
    }

    function check_setLayerAddress(uint256 adrs, uint32 l) public pure {
        bytes memory s = _bytes(adrs);
        Spec.setLayerAddress(s, l);
        assert(keccak256(_bytes(SLHDSA.setLayerAddress(adrs, l))) == keccak256(s));
    }

    function check_setTreeAddress(uint256 adrs, uint96 t) public pure {
        bytes memory s = _bytes(adrs);
        Spec.setTreeAddress(s, t);
        assert(keccak256(_bytes(SLHDSA.setTreeAddress(adrs, t))) == keccak256(s));
    }

    function check_setTypeAndClear(uint256 adrs, uint32 y) public pure {
        bytes memory s = _bytes(adrs);
        Spec.setTypeAndClear(s, y);
        assert(keccak256(_bytes(SLHDSA.setTypeAndClear(adrs, y))) == keccak256(s));
    }

    function check_setKeyPairAddress(uint256 adrs, uint32 i) public pure {
        bytes memory s = _bytes(adrs);
        Spec.setKeyPairAddress(s, i);
        assert(keccak256(_bytes(SLHDSA.setKeyPairAddress(adrs, i))) == keccak256(s));
    }

    /// setChainAddress and setTreeHeight are the same write in FIPS 205 (Table 1).
    function check_setWord2(uint256 adrs, uint32 i) public pure {
        bytes memory s = _bytes(adrs);
        Spec.setChainAddress(s, i);
        bytes memory s2 = _bytes(adrs);
        Spec.setTreeHeight(s2, i);
        assert(keccak256(_bytes(SLHDSA.setWord2(adrs, i))) == keccak256(s));
        assert(keccak256(s) == keccak256(s2));
    }

    /// setHashAddress and setTreeIndex likewise.
    function check_setWord3(uint256 adrs, uint32 i) public pure {
        bytes memory s = _bytes(adrs);
        Spec.setHashAddress(s, i);
        bytes memory s2 = _bytes(adrs);
        Spec.setTreeIndex(s2, i);
        assert(keccak256(_bytes(SLHDSA.setWord3(adrs, i))) == keccak256(s));
        assert(keccak256(s) == keccak256(s2));
    }

    function check_getters(uint256 adrs) public pure {
        bytes memory s = _bytes(adrs);
        assert(SLHDSA.getKeyPairAddress(adrs) == Spec.getKeyPairAddress(s));
        assert(SLHDSA.getTreeIndex(adrs) == Spec.getTreeIndex(s));
    }

    /// §11.2: the 22-byte ADRSc, left-aligned, then zeros.
    function check_compressedAddress(uint256 adrs) public pure {
        bytes memory c = Spec.compressed(_bytes(adrs));
        assert(c.length == 22);
        bytes32 want;
        assembly {
            want := mload(add(c, 0x20))
        }
        want &= ~bytes32(type(uint256).max >> 176);
        assert(bytes32(SLHDSA.compress(adrs)) == want);
    }

    // ── Algorithm 4, base_2b, for every b the SHA2 sets use as a = log2(t) ──

    /// Every digit position, concretely; the digest bytes stay symbolic. FORS reads
    /// k digits of a bits each, so outLen = k covers every position FIPS 205 uses.
    function _base2b(bytes32 x0, bytes32 x1, uint256 b, uint256 outLen) internal pure {
        bytes memory x = abi.encodePacked(x0, x1, bytes32(0));
        uint256 ptr;
        assembly {
            ptr := add(x, 0x20)
        }
        uint256[] memory want = Spec.base2b(x, b, outLen);
        for (uint256 i = 0; i < outLen; ++i) {
            assert(SLHDSA.base2b(ptr, b, i) == want[i]);
        }
    }

    // (a, k) per set: 128s (12, 14), 128f (6, 33), 192s (14, 17), 192f (8, 33),
    // 256s (14, 22), 256f (9, 35).

    function check_base2b_a6_k33(bytes32 x0, bytes32 x1) public pure {
        _base2b(x0, x1, 6, 33);
    }

    function check_base2b_a8_k33(bytes32 x0, bytes32 x1) public pure {
        _base2b(x0, x1, 8, 33);
    }

    function check_base2b_a9_k35(bytes32 x0, bytes32 x1) public pure {
        _base2b(x0, x1, 9, 35);
    }

    function check_base2b_a12_k14(bytes32 x0, bytes32 x1) public pure {
        _base2b(x0, x1, 12, 14);
    }

    function check_base2b_a14_k22(bytes32 x0, bytes32 x1) public pure {
        _base2b(x0, x1, 14, 22);
    }

    // ── Algorithm 8 lines 1–7: the WOTS+ digits, message and checksum ───────

    function _wots(bytes32 m, uint256 n) internal pure {
        bytes32 masked = m & ~bytes32(type(uint256).max >> (8 * n));
        uint256[] memory want = Spec.wotsDigits(Spec.slice(abi.encodePacked(masked), 0, n));
        for (uint256 i = 0; i < 2 * n + 3; ++i) {
            assert(SLHDSA.wotsDigit(uint256(masked), n, i) == want[i]);
        }
    }

    function check_wotsDigits_n16(bytes32 m) public pure {
        _wots(m, 16);
    }

    function check_wotsDigits_n24(bytes32 m) public pure {
        _wots(m, 24);
    }

    function check_wotsDigits_n32(bytes32 m) public pure {
        _wots(m, 32);
    }

    // ── Algorithm 20 lines 7–11: splitting the digest, per parameter set ────

    function _indices(uint256 set, bytes32 d0, bytes32 d1) internal pure {
        (, SLHDSA.Params memory p) = SLHDSA.params(set);
        bytes memory dig = abi.encodePacked(d0, d1, bytes32(0));
        uint256 ptr;
        assembly {
            ptr := add(dig, 0x20)
        }
        (uint256 t, uint256 l) = SLHDSA.digestIndices(p, ptr);
        (, uint256 st, uint256 sl) = Spec.digestIndices(dig, p.k, p.a, p.h, p.d);
        assert(t == st);
        assert(l == sl);
    }

    function check_digestIndices_128s(bytes32 d0, bytes32 d1) public pure {
        _indices(0, d0, d1);
    }

    function check_digestIndices_128f(bytes32 d0, bytes32 d1) public pure {
        _indices(1, d0, d1);
    }

    function check_digestIndices_192s(bytes32 d0, bytes32 d1) public pure {
        _indices(2, d0, d1);
    }

    function check_digestIndices_192f(bytes32 d0, bytes32 d1) public pure {
        _indices(3, d0, d1);
    }

    function check_digestIndices_256s(bytes32 d0, bytes32 d1) public pure {
        _indices(4, d0, d1);
    }

    function check_digestIndices_256f(bytes32 d0, bytes32 d1) public pure {
        _indices(5, d0, d1);
    }

    // ── F over SHA-256 (every SHA2 set), n = 16: the hashed bytes are exactly §11.2.1's ──

    function check_F_n16(bytes16 seed, bytes16 root, uint256 adrs, bytes16 m1) public view {
        SLHDSA.Params memory p;
        (, p) = SLHDSA.params(0);
        SLHDSA.Ctx memory c = SLHDSA.context(p, abi.encodePacked(seed, root));
        uint256 got = SLHDSA.F(c, adrs, uint256(bytes32(m1)));
        bytes memory want = Spec.F(abi.encodePacked(seed), _bytes(adrs), abi.encodePacked(m1));
        assert(bytes16(bytes32(got)) == bytes16(want));
        assert(uint128(got) == 0);
    }
}
