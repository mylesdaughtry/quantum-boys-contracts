// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import "../src/zknox/ZKNOX_falcon_encodings.sol";
import "../src/zknox/ZKNOX_falcon.sol";
import "../src/zknox/ZKNOX_falcon8.sol";

/// ZKNox experimental 8-lane Falcon-512 verifier vs the main one, on all 100 official NIST vectors.
contract Falcon8Bench is Test {
    ZKNOX_falcon falcon;
    ZKNOX_falcon8 falcon8;
    string json;

    function setUp() public {
        falcon = new ZKNOX_falcon();
        bytes memory runtime = vm.parseBytes(string.concat("0x", vm.readFile("test/f1600_zknox.hex")));
        bytes memory initCode = abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
        address helper;
        assembly { helper := create(0, add(initCode, 32), mload(initCode)) }
        require(helper != address(0), "helper deploy failed");
        falcon8 = new ZKNOX_falcon8(helper);
        json = vm.readFile("test/kat.json");
    }

    function _load(uint256 i) internal view returns (bytes memory m, bytes memory salt, uint256[] memory cs2, uint256[] memory ntth) {
        string memory p = string.concat(".v[", vm.toString(i), "]");
        bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
        bytes memory sm = vm.parseJsonBytes(json, string.concat(p, ".sm"));
        uint256 mlen = vm.parseJsonUint(json, string.concat(p, ".mlen"));
        uint256[] memory kpub;
        uint256[] memory s2;
        (kpub, s2, salt, m) = decompress_KAT(pk, sm, mlen);
        ntth = _ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(kpub));
        cs2 = _ZKNOX_NTT_Compact(s2);
    }

    function test_all100_falcon8_agreesWithMain() public {
        uint256 maxG; uint256 sum; uint256 minG = type(uint256).max;
        for (uint256 i; i < 100; ++i) {
            (bytes memory m, bytes memory salt, uint256[] memory cs2, uint256[] memory ntth) = _load(i);
            uint256 g = gasleft();
            bool ok = falcon8.verify(m, salt, cs2, ntth);
            uint256 used = g - gasleft();
            assertTrue(ok, "falcon8 rejected an official vector");
            assertTrue(falcon.verify(m, salt, cs2, ntth), "main rejected an official vector");
            if (used > maxG) maxG = used;
            if (used < minG) minG = used;
            sum += used;
            salt[2] ^= 0x01;
            assertFalse(falcon8.verify(m, salt, cs2, ntth), "falcon8 accepted a tampered salt");
            salt[2] ^= 0x01;
            cs2[3] ^= 1 << 17;
            assertFalse(falcon8.verify(m, salt, cs2, ntth), "falcon8 accepted a tampered s2");
            assertFalse(falcon.verify(m, salt, cs2, ntth), "main accepted a tampered s2");
        }
        console.log("falcon8 gas min", minG);
        console.log("falcon8 gas max", maxG);
        console.log("falcon8 gas mean", sum / 100);
    }

    function test_falcon8_32ByteDigest_gas() public {
        (, bytes memory salt, uint256[] memory cs2, uint256[] memory ntth) = _load(0);
        bytes memory digest = abi.encodePacked(keccak256("seal digest"));
        uint256 g = gasleft();
        bool ok = falcon8.verify(digest, salt, cs2, ntth);
        console.log("falcon8 gas, 32-byte message (expected false)", g - gasleft(), ok);
    }
}
