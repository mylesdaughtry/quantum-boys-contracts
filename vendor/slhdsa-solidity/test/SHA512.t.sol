// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SHA512} from "../src/SHA512.sol";

/// SHA-512 against Python's hashlib at every padding boundary (FIPS 180-4 §5.1.2: a message
/// whose length mod 128 is 112 or more needs a second padding block).
contract SHA512Test is Test {
    struct Case {
        bytes data;
        bytes digest;
    }

    function test_matchesHashlibAtEveryPaddingBoundary() public view {
        string memory json = vm.readFile("test/vectors/sha512.json");
        for (uint256 i = 0; i < 19; ++i) {
            string memory p = string.concat(".cases[", vm.toString(i), "]");
            bytes memory data = vm.parseJsonBytes(json, string.concat(p, ".data"));
            bytes memory digest = vm.parseJsonBytes(json, string.concat(p, ".digest"));
            assertEq(SHA512.hash(data), digest, string.concat("length ", vm.toString(data.length)));
        }
    }
}
