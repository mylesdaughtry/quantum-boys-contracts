// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test, console} from "forge-std/Test.sol";
import {decompress_KAT} from "ETHFALCON/ZKNOX_falcon_encodings.sol";
import {_ZKNOX_NTT_Compact} from "ETHFALCON/ZKNOX_falcon_utils.sol";
import {_ZKNOX_NTTFW_vectorized} from "ETHFALCON/ZKNOX_NTT_falcon.sol";
import {FalconVerifier} from "../src/verifiers/FalconVerifier.sol";
import {PQVerify} from "../src/seal/PQVerify.sol";

/// The Falcon adapter against the 100 official NIST Falcon-512 round-3 vectors
/// (vendor/ETHFALCON/test/falcon512-KAT.rsp, converted to test/data/falcon512-kat.json by
/// audit/falcon-bench/kat2json.py). The NIST encodings are converted to the adapter's compact form
/// here, the way the holder's wallet would do it.
contract FalconVerifierTest is Test {
    uint256 constant Q = 12289;

    FalconVerifier verifier;
    string json;

    function setUp() public {
        verifier = new FalconVerifier();
        json = vm.readFile("test/data/falcon512-kat.json");
    }

    function _load(uint256 i) internal view returns (bytes memory pk, bytes memory message, bytes memory sig) {
        string memory p = string.concat(".v[", vm.toString(i), "]");
        bytes memory nistPk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
        bytes memory sm = vm.parseJsonBytes(json, string.concat(p, ".sm"));
        uint256 mlen = vm.parseJsonUint(json, string.concat(p, ".mlen"));
        (uint256[] memory h, uint256[] memory s2, bytes memory salt, bytes memory m) = decompress_KAT(nistPk, sm, mlen);
        assertEq(m, vm.parseJsonBytes(json, string.concat(p, ".msg")));
        pk = abi.encodePacked(_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(h)));
        sig = abi.encodePacked(salt, _ZKNOX_NTT_Compact(s2));
        message = m;
    }

    /// Sets 16-bit coefficient `j` (0..511) of a compact polynomial that starts at byte `offset`.
    function _setCoeff(bytes memory b, uint256 offset, uint256 j, uint256 value) internal pure {
        uint256 word = j / 16;
        uint256 lane = j % 16;
        uint256 pos = offset + word * 32;
        uint256 w;
        assembly {
            w := mload(add(add(b, 32), pos))
        }
        w = (w & ~(uint256(0xffff) << (16 * lane))) | (value << (16 * lane));
        assembly {
            mstore(add(add(b, 32), pos), w)
        }
    }

    function test_all100NistVectors() public view {
        uint256 minG = type(uint256).max;
        uint256 maxG;
        bytes memory prevPk;
        for (uint256 i; i < 100; ++i) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _load(i);
            assertEq(pk.length, 1024);
            assertEq(sig.length, 1064);
            uint256 g = gasleft();
            assertTrue(verifier.verify(pk, m, sig), "official vector rejected");
            uint256 used = g - gasleft();
            if (used < minG) minG = used;
            if (used > maxG) maxG = used;

            assertFalse(verifier.verify(pk, bytes.concat(m, hex"00"), sig), "longer message accepted");
            bytes memory m2 = bytes.concat(m);
            m2[0] ^= 0x01;
            assertFalse(verifier.verify(pk, m2, sig), "changed message accepted");
            bytes memory s = bytes.concat(sig);
            s[1] ^= 0x01;
            assertFalse(verifier.verify(pk, m, s), "changed salt accepted");
            s = bytes.concat(sig);
            s[1063] ^= 0x01;
            assertFalse(verifier.verify(pk, m, s), "changed s2 accepted");
            bytes memory k = bytes.concat(pk);
            k[1023] ^= 0x01;
            assertFalse(verifier.verify(k, m, sig), "changed key accepted");
            // another vector's key
            if (i > 0) assertFalse(verifier.verify(prevPk, m, sig), "wrong key accepted");
            prevPk = pk;
        }
        console.log("adapter verify gas over the NIST vectors, min", minG);
        console.log("adapter verify gas over the NIST vectors, max", maxG);
    }

    function test_malformedInputReturnsFalse() public view {
        (bytes memory pk, bytes memory m, bytes memory sig) = _load(0);
        assertTrue(verifier.verify(pk, m, sig));

        _expectFalse(new bytes(0), m, sig);
        _expectFalse(pk, m, new bytes(0));
        _expectFalse(_slice(pk, 1023), m, sig);
        _expectFalse(bytes.concat(pk, hex"00"), m, sig);
        _expectFalse(pk, m, _slice(sig, 1063));
        _expectFalse(pk, m, bytes.concat(sig, hex"00"));
        _expectFalse(pk, m, new bytes(1064));
        _expectFalse(new bytes(1024), m, sig);

        // a key coefficient >= q: one key, one encoding
        bytes memory k = bytes.concat(pk);
        _setCoeff(k, 0, 7, Q);
        _expectFalse(k, m, sig);
        k = bytes.concat(pk);
        _setCoeff(k, 0, 511, 0xffff);
        _expectFalse(k, m, sig);

        // an s2 coefficient moved by q (same value mod q): refused, so signatures aren't malleable
        bytes memory s = bytes.concat(sig);
        uint256 c = _coeff(s, 40, 3);
        _setCoeff(s, 40, 3, c + Q <= 0xffff ? c + Q : c - Q);
        _expectFalse(pk, m, s);
    }

    function _coeff(bytes memory b, uint256 offset, uint256 j) internal pure returns (uint256) {
        uint256 pos = offset + (j / 16) * 32;
        uint256 w;
        assembly {
            w := mload(add(add(b, 32), pos))
        }
        return (w >> (16 * (j % 16))) & 0xffff;
    }

    function _slice(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[i];
        }
    }

    /// Calls verify at the low level: it must not revert and must return a clean false.
    function _expectFalse(bytes memory pk, bytes memory m, bytes memory sig) internal view {
        (bool ok, bytes memory ret) = address(verifier).staticcall(abi.encodeCall(FalconVerifier.verify, (pk, m, sig)));
        assertTrue(ok, "verifier reverted on malformed input");
        assertEq(ret.length, 32);
        assertEq(abi.decode(ret, (uint256)), 0);
    }

    /// The cost of the check a Seal actually makes: prefix + 32-byte digest, through PQVerify.
    function test_gas_sealSizedMessage() public view {
        (bytes memory pk,, bytes memory sig) = _load(0);
        bytes memory msg_ = PQVerify.message(keccak256("seal digest"));
        assertEq(msg_.length, 61);
        uint256 g = gasleft();
        bool ok = verifier.verify(pk, msg_, sig); // a full verification that ends in "no"
        uint256 used = g - gasleft();
        assertFalse(ok);
        console.log("adapter verify gas, 61-byte Seal message", used);
    }

    /// The adapter's runtime code has no storage, environment, call, create, log or gas opcodes.
    function test_bytecodeIsPure() public view {
        bytes memory code = address(verifier).code;
        uint256 cbor = (uint256(uint8(code[code.length - 2])) << 8) | uint256(uint8(code[code.length - 1]));
        uint256 end = code.length - 2 - cbor;
        for (uint256 i; i < end; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f; // skip PUSH data
                continue;
            }
            assertFalse(_forbidden(op), string.concat("forbidden opcode 0x", vm.toString(abi.encodePacked(op))));
        }
    }

    function _forbidden(uint8 op) internal pure returns (bool) {
        return op == 0x54 || op == 0x55 || op == 0x5c || op == 0x5d // SLOAD SSTORE TLOAD TSTORE
            || op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa || op == 0xff // create/call/selfdestruct
            || (op >= 0x40 && op <= 0x4a) // block environment
            || op == 0x31 || op == 0x32 || op == 0x3a || op == 0x3b || op == 0x3c || op == 0x3f // balance, origin, gasprice, extcode*
            || (op >= 0xa0 && op <= 0xa4) // logs
            || op == 0x5a; // GAS
    }
}
