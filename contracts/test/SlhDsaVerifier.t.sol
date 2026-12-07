// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test, console} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {SLHDSA} from "SLHDSA/SLHDSA.sol";
import {SlhDsaVerifier} from "../src/verifiers/SlhDsaVerifier.sol";
import {PQVerify} from "../src/seal/PQVerify.sol";

/// The SLH-DSA-SHA2-128s adapter against two independent sources:
///   - NIST's own ACVP sigVer vectors (test/data/slhdsa128s-acvp.json, taken straight from
///     usnistgov/ACVP-Server, not from the library's repository): valid signatures, and signatures
///     with R, FORS or hypertree bytes changed, a changed message, too short, too long
///   - fresh keys and signatures made by OpenSSL on this machine (test/data/slhdsa128s-openssl.json)
/// Both files are built by audit/slhdsa-bench/make_fixtures.py.
contract SlhDsaVerifierTest is Test {
    uint256 constant PK_LEN = 32;
    uint256 constant SIG_LEN = 7856;
    uint256 constant N = 16;
    uint256 constant FORS_LEN = 14 * 13 * 16; // k (a + 1) n
    uint256 constant SHA256_PRECOMPILE = 2;

    SlhDsaVerifier verifier;
    string acvp;
    string ossl;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        acvp = vm.readFile("test/data/slhdsa128s-acvp.json");
        ossl = vm.readFile("test/data/slhdsa128s-openssl.json");
    }

    struct Case {
        uint256 tcId;
        bytes pk;
        bytes message;
        bytes context;
        bytes signature;
        bool testPassed;
        string reason;
    }

    function _acvp(string memory group, uint256 i) internal view returns (Case memory c) {
        string memory p = string.concat(".", group, "[", vm.toString(i), "]");
        c.tcId = vm.parseJsonUint(acvp, string.concat(p, ".tcId"));
        c.pk = vm.parseJsonBytes(acvp, string.concat(p, ".pk"));
        c.message = vm.parseJsonBytes(acvp, string.concat(p, ".message"));
        c.context = vm.parseJsonBytes(acvp, string.concat(p, ".context"));
        c.signature = vm.parseJsonBytes(acvp, string.concat(p, ".signature"));
        c.testPassed = vm.parseJsonBool(acvp, string.concat(p, ".testPassed"));
        c.reason = vm.parseJsonString(acvp, string.concat(p, ".reason"));
    }

    function _count(string memory group) internal view returns (uint256) {
        return vm.parseJsonUint(acvp, string.concat(".counts.", group));
    }

    function _label(Case memory c) internal pure returns (string memory) {
        return string.concat("tcId ", vm.toString(c.tcId), ": ", c.reason);
    }

    // ------------------------------------------------------------ NIST ACVP

    /// Pure SLH-DSA (FIPS 205 Algorithm 24), the mode the Seals use. Every case gives NIST's
    /// answer through the library with its context; cases with an empty context give it through
    /// the adapter too, and a valid signature made under a non-empty context fails through the
    /// adapter (which always uses the empty context).
    function test_nistAcvp_pure() public view {
        uint256 n = _count("pure");
        assertEq(n, 14);
        uint256 valid;
        uint256 viaAdapter;
        for (uint256 i; i < n; ++i) {
            Case memory c = _acvp("pure", i);
            assertEq(
                SLHDSA.verifyWithContext(0, c.pk, c.context, c.message, c.signature), c.testPassed, _label(c)
            );
            bool adapter = verifier.verify(c.pk, c.message, c.signature);
            if (c.context.length == 0) {
                assertEq(adapter, c.testPassed, _label(c));
                ++viaAdapter;
            } else {
                assertFalse(adapter, string.concat(_label(c), " (passed under the wrong context)"));
            }
            if (c.testPassed) ++valid;
        }
        assertEq(valid, 2);
        console.log("ACVP pure cases checked through the adapter with an empty context:", viaAdapter);
    }

    /// slh_verify_internal (FIPS 205 Algorithm 20), the core under both interfaces.
    function test_nistAcvp_internal() public view {
        uint256 n = _count("internal");
        assertEq(n, 14);
        for (uint256 i; i < n; ++i) {
            Case memory c = _acvp("internal", i);
            assertEq(SLHDSA.verifyInternal(0, c.pk, c.message, c.signature), c.testPassed, _label(c));
        }
    }

    /// A HashSLH-DSA (pre-hash) signature never passes as a pure one, under any context.
    function test_nistAcvp_preHashSignaturesNeverPassAsPure() public view {
        uint256 n = _count("preHash");
        assertEq(n, 14);
        for (uint256 i; i < n; ++i) {
            Case memory c = _acvp("preHash", i);
            assertFalse(SLHDSA.verifyWithContext(0, c.pk, c.context, c.message, c.signature), _label(c));
            assertFalse(verifier.verify(c.pk, c.message, c.signature), _label(c));
        }
    }

    // ------------------------------------------------------------ OpenSSL

    function _ossl(uint256 i) internal view returns (bytes memory pk, bytes memory message, bytes memory sig) {
        string memory p = string.concat(".cases[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(ossl, string.concat(p, ".pk"));
        message = vm.parseJsonBytes(ossl, string.concat(p, ".message"));
        sig = vm.parseJsonBytes(ossl, string.concat(p, ".signature"));
    }

    function _osslCount() internal view returns (uint256) {
        return vm.parseJsonUint(ossl, ".count");
    }

    /// Fresh keys and signatures from OpenSSL (an independent implementation) all verify, and
    /// changing any part of the signature, the message or the key makes them fail.
    function test_openssl_realKeys() public view {
        uint256 n = _osslCount();
        assertGe(n, 20);
        bytes memory prevPk;
        for (uint256 i; i < n; ++i) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _ossl(i);
            assertEq(pk.length, PK_LEN);
            assertEq(sig.length, SIG_LEN);
            string memory tag = string.concat("OpenSSL case ", vm.toString(i));
            assertTrue(verifier.verify(pk, m, sig), string.concat(tag, ": valid signature rejected"));

            assertFalse(verifier.verify(pk, m, _flip(sig, 0)), string.concat(tag, ": changed R accepted"));
            assertFalse(verifier.verify(pk, m, _flip(sig, N + 7)), string.concat(tag, ": changed FORS key accepted"));
            assertFalse(verifier.verify(pk, m, _flip(sig, N + FORS_LEN - 1)), string.concat(tag, ": changed FORS path accepted"));
            assertFalse(verifier.verify(pk, m, _flip(sig, N + FORS_LEN)), string.concat(tag, ": changed WOTS+ accepted"));
            assertFalse(verifier.verify(pk, m, _flip(sig, SIG_LEN - 1)), string.concat(tag, ": changed top layer accepted"));
            assertFalse(verifier.verify(pk, bytes.concat(m, hex"00"), sig), string.concat(tag, ": longer message accepted"));
            if (m.length > 0) {
                assertFalse(verifier.verify(pk, _flip(m, m.length - 1), sig), string.concat(tag, ": changed message accepted"));
            }
            assertFalse(verifier.verify(_flip(pk, 0), m, sig), string.concat(tag, ": changed PK.seed accepted"));
            assertFalse(verifier.verify(_flip(pk, 31), m, sig), string.concat(tag, ": changed PK.root accepted"));
            if (prevPk.length != 0 && keccak256(prevPk) != keccak256(pk)) {
                assertFalse(verifier.verify(prevPk, m, sig), string.concat(tag, ": another key accepted"));
            }
            prevPk = pk;
        }
    }

    /// The context binds: an OpenSSL signature (empty context) fails under any other context.
    function test_openssl_contextBinds() public view {
        (bytes memory pk, bytes memory m, bytes memory sig) = _ossl(0);
        assertTrue(SLHDSA.verifyWithContext(0, pk, "", m, sig));
        assertFalse(SLHDSA.verifyWithContext(0, pk, hex"00", m, sig));
        assertFalse(SLHDSA.verifyWithContext(0, pk, "QuantumBoys", m, sig));
        // and the internal interface (no 0x00 ‖ 0x00 domain bytes) does not accept it either
        assertFalse(SLHDSA.verifyInternal(0, pk, m, sig));
    }

    // ------------------------------------------------------------ malformed input

    function test_malformedInputReturnsFalse() public view {
        (bytes memory pk, bytes memory m, bytes memory sig) = _ossl(0);
        assertTrue(verifier.verify(pk, m, sig));

        _expectFalse(new bytes(0), m, sig);
        _expectFalse(pk, m, new bytes(0));
        _expectFalse(_slice(pk, 31), m, sig);
        _expectFalse(bytes.concat(pk, hex"00"), m, sig);
        _expectFalse(bytes.concat(pk, pk), m, sig); // a 64-byte (SHA2-256) key
        _expectFalse(pk, m, _slice(sig, SIG_LEN - 1));
        _expectFalse(pk, m, bytes.concat(sig, hex"00"));
        _expectFalse(pk, m, new bytes(17088)); // a SHA2-128f-sized signature
        _expectFalse(pk, m, new bytes(SIG_LEN));
        _expectFalse(new bytes(PK_LEN), m, sig);
        _expectFalse(new bytes(PK_LEN), m, new bytes(SIG_LEN));
    }

    /// forge-config: default.fuzz.runs = 256
    function testFuzz_wrongLengthsReturnFalse(bytes calldata pk, bytes calldata m, bytes calldata sig) public view {
        vm.assume(pk.length != PK_LEN || sig.length != SIG_LEN);
        _expectFalse(pk, m, sig);
    }

    /// Random bytes of the right lengths: a full verification runs and says no, without reverting.
    /// forge-config: default.fuzz.runs = 32
    function testFuzz_randomSignatureReturnsFalse(bytes32 pk, uint256 seed, bytes calldata m) public view {
        bytes memory sig = new bytes(SIG_LEN);
        for (uint256 i; i < SIG_LEN; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(sig, 32), i), w)
            }
        }
        _expectFalse(abi.encodePacked(pk), m, sig);
    }

    /// Calls verify at the low level: it must not revert and must return a clean false.
    function _expectFalse(bytes memory pk, bytes memory m, bytes memory sig) internal view {
        (bool ok, bytes memory ret) = address(verifier).staticcall(abi.encodeCall(SlhDsaVerifier.verify, (pk, m, sig)));
        assertTrue(ok, "verifier reverted on malformed input");
        assertEq(ret.length, 32);
        assertEq(abi.decode(ret, (uint256)), 0);
    }

    // ------------------------------------------------------------ gas

    /// The check a Seal actually makes: a valid signature over prefix ‖ digest.
    function test_gas_sealSizedMessage() public view {
        uint256 n = _osslCount();
        uint256 maxG;
        uint256 found;
        for (uint256 i; i < n; ++i) {
            (bytes memory pk, bytes memory m, bytes memory sig) = _ossl(i);
            if (m.length != 61) continue;
            assertEq(_slice(m, 29), bytes(PQVerify.PREFIX));
            uint256 g = gasleft();
            bool ok = verifier.verify(pk, m, sig);
            uint256 used = g - gasleft();
            assertTrue(ok);
            if (used > maxG) maxG = used;
            ++found;
        }
        assertGt(found, 0);
        assertLt(maxG, 2_500_000);
        console.log("adapter verify gas, valid 61-byte Seal message (max over the OpenSSL cases)", maxG);
    }

    // ------------------------------------------------------------ purity

    /// The adapter's runtime code has no storage, environment, value-call, create or log opcodes.
    /// It needs STATICCALL and GAS for the SHA-256 precompile; the next test pins that down.
    function test_bytecodeIsPure() public view {
        bytes memory code = address(verifier).code;
        uint256 cbor = (uint256(uint8(code[code.length - 2])) << 8) | uint256(uint8(code[code.length - 1]));
        uint256 end = code.length - 2 - cbor;
        uint256 staticcalls;
        for (uint256 i; i < end; ++i) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f; // skip PUSH data
                continue;
            }
            if (op == 0xfa) ++staticcalls;
            assertFalse(_forbidden(op), string.concat("forbidden opcode 0x", vm.toString(abi.encodePacked(op))));
        }
        assertGt(staticcalls, 0);
    }

    function _forbidden(uint8 op) internal pure returns (bool) {
        return op == 0x54 || op == 0x55 || op == 0x5c || op == 0x5d // SLOAD SSTORE TLOAD TSTORE
            || op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xff // create/call/selfdestruct
            || (op >= 0x40 && op <= 0x4a) // block environment
            || op == 0x31 || op == 0x32 || op == 0x33 || op == 0x3a || op == 0x3b || op == 0x3c || op == 0x3f // balance, origin, caller, gasprice, extcode*
            || op == 0x47 || (op >= 0xa0 && op <= 0xa4); // selfbalance, logs
    }

    /// Recorded on real verifications (valid, tampered, NIST): the only account the adapter ever
    /// touches is the SHA-256 precompile, by STATICCALL, and no storage is read or written.
    function test_onlyCallsTheSha256Precompile() public {
        (bytes memory pk, bytes memory m, bytes memory sig) = _ossl(1);
        Case memory c = _acvp("pure", 0);
        vm.startStateDiffRecording();
        verifier.verify(pk, m, sig);
        verifier.verify(pk, m, _flip(sig, 500));
        verifier.verify(c.pk, c.message, c.signature);
        VmSafe.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        uint256 precompileCalls;
        for (uint256 i; i < accesses.length; ++i) {
            VmSafe.AccountAccess memory a = accesses[i];
            assertEq(a.storageAccesses.length, 0, "storage touched");
            assertEq(a.value, 0, "value moved");
            if (a.account == address(verifier)) {
                assertEq(a.accessor, address(this));
            } else {
                assertEq(a.accessor, address(verifier), "something else was called");
                assertEq(a.account, address(uint160(SHA256_PRECOMPILE)), "a call to something other than SHA-256");
                assertTrue(a.kind == VmSafe.AccountAccessKind.StaticCall, "not a STATICCALL");
                ++precompileCalls;
            }
        }
        assertGt(precompileCalls, 1000);
        console.log("SHA-256 precompile calls over three verifications", precompileCalls);
    }

    // ------------------------------------------------------------ helpers

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[i] ^= 0x01;
    }

    function _slice(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[i];
        }
    }
}
