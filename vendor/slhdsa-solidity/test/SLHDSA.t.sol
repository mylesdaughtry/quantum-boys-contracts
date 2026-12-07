// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {SLHDSA} from "../src/SLHDSA.sol";

/// Exposes the library so a call's gas can be measured on its own.
contract SLHDSAHarness {
    function verify(uint256 set, bytes calldata pk, bytes calldata ctx, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SLHDSA.verifyWithContext(set, pk, ctx, message, sig);
    }

    function verifyInternal(uint256 set, bytes calldata pk, bytes calldata mPrime, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SLHDSA.verifyInternal(set, pk, mPrime, sig);
    }
}

/// FIPS 205 SLH-DSA, the six SHA2 parameter sets, against two independent sources: NIST's
/// ACVP sigVer vectors (every passing and failing case of the pure and internal interfaces)
/// and deterministic signatures from the slh-dsa Python implementation (py/gen_vectors.py).
contract SLHDSATest is Test {
    SLHDSAHarness internal h = new SLHDSAHarness();

    string[6] internal FILES =
        ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f"];

    function _acvp(uint256 set) internal view {
        string memory json = vm.readFile(string.concat("test/vectors/", FILES[set], ".json"));
        uint256 passing;
        for (uint256 i = 0; i < 28; ++i) {
            string memory p = string.concat(".acvp[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
            bytes memory message = vm.parseJsonBytes(json, string.concat(p, ".message"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));
            bool want = vm.parseJsonBool(json, string.concat(p, ".passed"));
            bool got = vm.parseJsonBool(json, string.concat(p, ".internal"))
                ? h.verifyInternal(set, pk, message, sig)
                : h.verify(set, pk, vm.parseJsonBytes(json, string.concat(p, ".context")), message, sig);
            assertEq(got, want, string.concat(FILES[set], " ACVP tcId ", vm.toString(vm.parseJsonUint(json, string.concat(p, ".tcId")))));
            if (want) ++passing;
        }
        assertEq(passing, 4, "every set has four passing ACVP cases");
    }

    function _diff(uint256 set) internal {
        string memory json = vm.readFile(string.concat("test/vectors/", FILES[set], ".json"));
        for (uint256 i = 0; i < 4; ++i) {
            string memory p = string.concat(".diff[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
            bytes memory message = vm.parseJsonBytes(json, string.concat(p, ".message"));
            bytes memory ctx = vm.parseJsonBytes(json, string.concat(p, ".context"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));
            uint256 g = gasleft();
            assertTrue(h.verify(set, pk, ctx, message, sig), string.concat(FILES[set], " differential ", vm.toString(i)));
            if (i == 1) console.log(FILES[set], "verify gas, 32-byte message:", g - gasleft());
            // The same signature under another context, or with a flipped byte anywhere, fails.
            assertFalse(h.verify(set, pk, abi.encodePacked(ctx, uint8(1)), message, sig));
            uint256 at = uint256(keccak256(abi.encode(set, i))) % sig.length;
            sig[at] ^= 0x01;
            assertFalse(h.verify(set, pk, ctx, message, sig), "flipped signature byte");
        }
    }

    function test_SHA2_128s() public {
        _acvp(0);
        _diff(0);
    }

    function test_SHA2_128f() public {
        _acvp(1);
        _diff(1);
    }

    function test_SHA2_192s() public {
        _acvp(2);
        _diff(2);
    }

    function test_SHA2_192f() public {
        _acvp(3);
        _diff(3);
    }

    function test_SHA2_256s() public {
        _acvp(4);
        _diff(4);
    }

    function test_SHA2_256f() public {
        _acvp(5);
        _diff(5);
    }

    /// Malformed input is a `false`, never a revert.
    function test_malformedInputIsFalse() public view {
        string memory json = vm.readFile("test/vectors/sha2-128s.json");
        bytes memory pk = vm.parseJsonBytes(json, ".diff[1].pk");
        bytes memory message = vm.parseJsonBytes(json, ".diff[1].message");
        bytes memory sig = vm.parseJsonBytes(json, ".diff[1].signature");
        assertTrue(h.verify(0, pk, "", message, sig));
        // Unknown and SHAKE-less ids.
        for (uint256 s = 6; s < 300; s += 37) assertFalse(h.verify(s, pk, "", message, sig));
        // The right signature under another set's id is the wrong length for it.
        assertFalse(h.verify(1, pk, "", message, sig));
        // Truncated, extended, empty.
        assertFalse(h.verify(0, pk, "", message, _slice(sig, sig.length - 1)));
        assertFalse(h.verify(0, pk, "", message, abi.encodePacked(sig, uint8(0))));
        assertFalse(h.verify(0, pk, "", message, ""));
        assertFalse(h.verify(0, _slice(pk, 31), "", message, sig));
        assertFalse(h.verify(0, "", "", message, sig));
        // A context of 256 bytes.
        assertFalse(h.verify(0, pk, new bytes(256), message, sig));
    }

    function _slice(bytes memory b, uint256 len) internal pure returns (bytes memory r) {
        r = new bytes(len);
        for (uint256 i = 0; i < len; ++i) r[i] = b[i];
    }
}
