// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IERC165} from "pq-verifier-interface/IERC165.sol";
import {IPQVerifier} from "pq-verifier-interface/IPQVerifier.sol";
import {PQAlgorithms} from "pq-verifier-interface/PQAlgorithms.sol";
import {SLHDSA} from "../src/SLHDSA.sol";
import {SLHDSAVerifier} from "../src/SLHDSAVerifier.sol";

/// The library with an empty context, as a contract, to compare against.
contract SLHDSALibrary {
    function verify(uint256 set, bytes calldata pk, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SLHDSA.verify(set, pk, message, sig);
    }
}

/// `SLHDSAVerifier` answers through `IPQVerifier` exactly as the library does with an empty
/// context, for every vector of every set, and returns false (never reverts) on any other id
/// or malformed input.
contract SLHDSAVerifierTest is Test {
    IPQVerifier internal v = IPQVerifier(address(new SLHDSAVerifier()));
    SLHDSALibrary internal lib = new SLHDSALibrary();

    string[6] internal FILES =
        ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f"];

    uint256[6] internal IDS = [
        PQAlgorithms.SLH_DSA_SHA2_128S,
        PQAlgorithms.SLH_DSA_SHA2_128F,
        PQAlgorithms.SLH_DSA_SHA2_192S,
        PQAlgorithms.SLH_DSA_SHA2_192F,
        PQAlgorithms.SLH_DSA_SHA2_256S,
        PQAlgorithms.SLH_DSA_SHA2_256F
    ];

    /// Every ACVP case and every differential signature of `set`: the interface gives the
    /// library's empty-context answer. Where the vector itself has an empty context and the
    /// pure interface, that answer is also the vector's expected one.
    function _agree(uint256 set) internal view {
        string memory json = vm.readFile(string.concat("test/vectors/", FILES[set], ".json"));
        uint256 checkedAgainstVector;
        uint256 accepted;
        for (uint256 i = 0; i < 28; ++i) {
            string memory p = string.concat(".acvp[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
            bytes memory message = vm.parseJsonBytes(json, string.concat(p, ".message"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));
            bool got = v.verify(IDS[set], pk, message, sig);
            assertEq(got, lib.verify(set, pk, message, sig), string.concat(FILES[set], " ACVP case ", vm.toString(i)));
            if (
                !vm.parseJsonBool(json, string.concat(p, ".internal"))
                    && vm.parseJsonBytes(json, string.concat(p, ".context")).length == 0
            ) {
                assertEq(got, vm.parseJsonBool(json, string.concat(p, ".passed")));
                ++checkedAgainstVector;
            }
            if (got) ++accepted;
        }
        for (uint256 i = 0; i < 4; ++i) {
            string memory p = string.concat(".diff[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
            bytes memory message = vm.parseJsonBytes(json, string.concat(p, ".message"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));
            bool emptyCtx = vm.parseJsonBytes(json, string.concat(p, ".context")).length == 0;
            bool got = v.verify(IDS[set], pk, message, sig);
            assertEq(got, lib.verify(set, pk, message, sig), string.concat(FILES[set], " differential ", vm.toString(i)));
            // These signatures are valid under their own context: through the interface,
            // exactly those made with the empty context verify.
            assertEq(got, emptyCtx, string.concat(FILES[set], " differential ", vm.toString(i), " context"));
            if (got) ++accepted;
            if (emptyCtx) {
                ++checkedAgainstVector;
                // The same signature under every other id is rejected.
                for (uint256 o = 0; o < 6; ++o) if (o != set) assertFalse(v.verify(IDS[o], pk, message, sig));
                assertFalse(v.verify(PQAlgorithms.SLH_DSA_SHAKE_128S + set, pk, message, sig));
                assertFalse(v.verify(set, pk, message, sig), "the library's own numbering is not an id");
                // A flipped byte fails through the interface as in the library.
                uint256 pos = uint256(keccak256(abi.encode(set, i))) % sig.length;
                sig[pos] ^= 0x01;
                assertFalse(v.verify(IDS[set], pk, message, sig));
                assertFalse(lib.verify(set, pk, message, sig));
            }
        }
        assertEq(checkedAgainstVector, 3, "one empty-context ACVP case and two empty-context signatures");
        assertEq(accepted, 2, "the two empty-context differential signatures verify");
    }

    function test_SHA2_128s() public view {
        _agree(0);
    }

    function test_SHA2_128f() public view {
        _agree(1);
    }

    function test_SHA2_192s() public view {
        _agree(2);
    }

    function test_SHA2_192f() public view {
        _agree(3);
    }

    function test_SHA2_256s() public view {
        _agree(4);
    }

    function test_SHA2_256f() public view {
        _agree(5);
    }

    function test_supportsAlgorithmExactlyTheSHA2Sets() public view {
        for (uint256 id = 0; id < 0x0400; ++id) {
            bool want = id >= 0x0201 && id <= 0x0206;
            assertEq(v.supportsAlgorithm(id), want, vm.toString(id));
        }
        for (uint256 id = PQAlgorithms.SLH_DSA_SHAKE_128S; id <= PQAlgorithms.SLH_DSA_SHAKE_256F; ++id) {
            assertTrue(PQAlgorithms.isDefined(id));
            assertFalse(v.supportsAlgorithm(id));
        }
        assertFalse(v.supportsAlgorithm(type(uint256).max));
        assertFalse(v.supportsAlgorithm(0x0201 + (uint256(1) << 128)));
    }

    function test_supportsInterface() public view {
        assertEq(type(IPQVerifier).interfaceId, bytes4(0x97b4ac55));
        assertTrue(v.supportsInterface(0x97b4ac55));
        assertTrue(v.supportsInterface(0x01ffc9a7));
        assertEq(type(IERC165).interfaceId, bytes4(0x01ffc9a7));
        assertFalse(v.supportsInterface(0xffffffff));
        assertFalse(v.supportsInterface(0x00000000));
    }

    /// A valid 128s signature under unknown, other-family and unsupported ids, and with
    /// malformed lengths: false every time, never a revert.
    function test_malformedInputIsFalse() public view {
        string memory json = vm.readFile("test/vectors/sha2-128s.json");
        bytes memory pk = vm.parseJsonBytes(json, ".diff[0].pk");
        bytes memory message = vm.parseJsonBytes(json, ".diff[0].message");
        bytes memory sig = vm.parseJsonBytes(json, ".diff[0].signature");
        assertTrue(v.verify(PQAlgorithms.SLH_DSA_SHA2_128S, pk, message, sig));

        uint256[12] memory others = [
            0,
            1,
            PQAlgorithms.ML_DSA_44,
            PQAlgorithms.ML_DSA_65,
            PQAlgorithms.ML_DSA_87,
            0x0200,
            0x0207,
            PQAlgorithms.SLH_DSA_SHAKE_128S,
            PQAlgorithms.FN_DSA_512,
            PQAlgorithms.FN_DSA_1024,
            0x0201 + (uint256(1) << 8 * 16),
            type(uint256).max
        ];
        for (uint256 i = 0; i < others.length; ++i) assertFalse(v.verify(others[i], pk, message, sig));

        uint256 id = PQAlgorithms.SLH_DSA_SHA2_128S;
        assertFalse(v.verify(id, pk, message, _slice(sig, sig.length - 1)));
        assertFalse(v.verify(id, pk, message, bytes.concat(sig, hex"00")));
        assertFalse(v.verify(id, pk, message, ""));
        assertFalse(v.verify(id, _slice(pk, 31), message, sig));
        assertFalse(v.verify(id, bytes.concat(pk, hex"00"), message, sig));
        assertFalse(v.verify(id, "", message, sig));
        assertFalse(v.verify(id, "", "", ""));
        assertFalse(v.verify(id, pk, bytes.concat(message, hex"00"), sig));
    }

    /// Arbitrary input never reverts. Supported ids with random bytes are rejected (a random
    /// string of the right length is not a signature); other ids are rejected outright.
    function testFuzz_neverReverts(uint256 algorithm, bytes calldata pk, bytes calldata message, bytes calldata sig)
        public
        view
    {
        assertFalse(v.verify(algorithm, pk, message, sig));
        assertFalse(v.verify(0x0201 + (algorithm % 6), pk, message, sig));
    }

    /// Right-length keys and signatures of random bytes, for every supported id.
    function testFuzz_rightLengthGarbageIsFalse(uint8 which, bytes32 seed) public view {
        uint256 set = which % 2; // the category 1 sets; the others cost tens of millions of gas
        uint256[2] memory sigLen = [uint256(7856), 17088];
        bytes memory pk = abi.encodePacked(seed, keccak256(abi.encode(seed)));
        bytes memory sig = new bytes(sigLen[set]);
        for (uint256 i = 0; i < sig.length; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j = 0; j < 32 && i + j < sig.length; ++j) sig[i + j] = w[j];
        }
        assertFalse(v.verify(IDS[set], _slice(pk, 32), "message", sig));
    }

    function _slice(bytes memory b, uint256 len) internal pure returns (bytes memory r) {
        r = new bytes(len);
        for (uint256 i = 0; i < len; ++i) r[i] = b[i];
    }
}
