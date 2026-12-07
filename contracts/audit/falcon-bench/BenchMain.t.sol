// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import "../src/zknox/ZKNOX_falcon_encodings.sol";
import "../src/zknox/ZKNOX_falcon.sol";

/// Runs ZKNox's NIST Falcon-512 verifier on all 100 official NIST round-3 KAT vectors and measures gas.
contract FalconBench is Test {
    ZKNOX_falcon falcon;
    string json;

    function setUp() public {
        falcon = new ZKNOX_falcon();
        json = vm.readFile("test/kat.json");
    }

    function _load(uint256 i)
        internal
        view
        returns (bytes memory m, bytes memory salt, uint256[] memory cs2, uint256[] memory ntth)
    {
        string memory p = string.concat(".v[", vm.toString(i), "]");
        bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
        bytes memory sm = vm.parseJsonBytes(json, string.concat(p, ".sm"));
        uint256 mlen = vm.parseJsonUint(json, string.concat(p, ".mlen"));
        bytes memory expected = vm.parseJsonBytes(json, string.concat(p, ".msg"));
        uint256[] memory kpub;
        uint256[] memory s2;
        (kpub, s2, salt, m) = decompress_KAT(pk, sm, mlen);
        require(keccak256(m) == keccak256(expected), "message mismatch");
        ntth = _ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(kpub));
        cs2 = _ZKNOX_NTT_Compact(s2);
    }

    function test_all100NistVectors_gas() public {
        uint256 minG = type(uint256).max;
        uint256 maxG;
        uint256 sum;
        for (uint256 i; i < 100; ++i) {
            (bytes memory m, bytes memory salt, uint256[] memory cs2, uint256[] memory ntth) = _load(i);
            uint256 g = gasleft();
            bool ok = falcon.verify(m, salt, cs2, ntth);
            uint256 used = g - gasleft();
            assertTrue(ok, "official vector rejected");
            if (used < minG) minG = used;
            if (used > maxG) maxG = used;
            sum += used;
            // tampered message and tampered salt must fail
            bytes memory m2 = bytes.concat(m, hex"00");
            assertFalse(falcon.verify(m2, salt, cs2, ntth), "tampered message accepted");
            salt[1] ^= 0x01;
            assertFalse(falcon.verify(m, salt, cs2, ntth), "tampered salt accepted");
        }
        console.log("verify gas min", minG);
        console.log("verify gas max", maxG);
        console.log("verify gas mean", sum / 100);
    }

    function test_32ByteDigest_gas() public {
        // Our Seals sign a 32-byte digest; check the cost for that message size with vector 0's key.
        (, bytes memory salt, uint256[] memory cs2, uint256[] memory ntth) = _load(0);
        bytes memory digest = abi.encodePacked(keccak256("seal digest"));
        uint256 g = gasleft();
        bool ok = falcon.verify(digest, salt, cs2, ntth);
        console.log("verify gas, 32-byte message (expected false)", g - gasleft(), ok);
    }
}
