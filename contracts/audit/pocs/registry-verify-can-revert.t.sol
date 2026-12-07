// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";
import {MockPQVerifier} from "../mocks/MockPQVerifier.sol";

/// TEST ONLY. A buggy (not necessarily malicious) adapter: it answers correctly for well-formed
/// 40-byte signatures, so it passes the registry's known-answer test (the KAT and both of its
/// mutations keep the length), but for any other length it either exits with empty return data
/// (as an assembly early-exit would) or returns a non-canonical "bool" (e.g. an error code 2).
contract BuggyAdapter {
    MockPQVerifier public immutable inner;
    uint256 public immutable mode; // 0 = empty return, 1 = returns uint256(2), 2 = returns 1 byte

    constructor(MockPQVerifier inner_, uint256 mode_) {
        inner = inner_;
        mode = mode_;
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (signature.length == 40) return inner.verify(publicKey, message, signature);
        uint256 m = mode;
        assembly {
            if eq(m, 0) { return(0, 0) }
            if eq(m, 1) {
                mstore(0, 2)
                return(0, 32)
            }
            mstore(0, 0)
            return(0, 1)
        }
    }
}

contract RegistryVerifyCanRevertPoC is Base {
    Seal council;
    bytes councilPk = bytes("council falcon");

    function setUp() public override {
        super.setUp();
        council = _sealFor(councilPk, bytes("council backup"));
        registry.setGovernor(address(council));
    }

    /// Install `next` as the Falcon verifier through the real path: governor proposal (KAT runs),
    /// 30-day timelock, permissionless activate (KAT runs again).
    function _install(address next) internal {
        VerifierRegistry.KnownAnswer memory none;
        _exec(
            council,
            councilPk,
            _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, next, none))),
            0
        );
        vm.warp(vm.getBlockTimestamp() + registry.TIMELOCK());
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), next);
    }

    function _registryVerifyReverts(bytes memory pk, bytes memory sig) internal view returns (bool reverted) {
        (bool ok,) = address(registry).staticcall(
            abi.encodeCall(VerifierRegistry.verify, (FALCON, pk, bytes("some message"), sig))
        );
        return !ok;
    }

    function _isValidSignatureReverts(Seal seal, bytes memory pk, bytes memory sig)
        internal
        view
        returns (bool reverted)
    {
        (bool ok,) = address(seal).staticcall(
            abi.encodeCall(Seal.isValidSignature, (keccak256("an order"), abi.encode(pk, sig)))
        );
        return !ok;
    }

    function _check(uint256 mode) internal {
        Seal seal = _aliceSeal();
        BuggyAdapter adapter = new BuggyAdapter(falcon, mode);
        _install(address(adapter)); // passes KAT twice: propose and activate

        // Well-formed signatures still work, so the adapter looks healthy.
        bytes32 h = keccak256("an order");
        bytes memory good = falcon.sign(alicePk, abi.encodePacked(seal.erc1271Digest(h)));
        assertEq(seal.isValidSignature(h, abi.encode(alicePk, good)), Seal.isValidSignature.selector);

        // A garbage (wrong-length) signature: the documented behaviour is "returns false, never
        // reverts", and ERC-1271 should answer 0xffffffff. Instead both revert.
        bytes memory garbage = hex"deadbeef";
        assertTrue(_registryVerifyReverts(alicePk, garbage), "registry.verify should have reverted (bug)");
        assertTrue(_isValidSignatureReverts(seal, alicePk, garbage), "isValidSignature should have reverted (bug)");
    }

    function test_emptyReturnData_makesVerifyRevert() public {
        _check(0);
    }

    function test_nonCanonicalBool_makesVerifyRevert() public {
        _check(1);
    }

    function test_shortReturnData_makesVerifyRevert() public {
        _check(2);
    }

    /// A verifier whose code disappears (e.g. a 7702-delegated EOA that clears its delegation):
    /// solc skips the extcodesize check for calls that expect return data, the call "succeeds"
    /// with empty data, and decoding reverts outside the try/catch.
    function test_verifierCodeGone_makesVerifyRevert() public {
        Seal seal = _aliceSeal();
        vm.etch(address(falcon), "");
        assertEq(address(falcon).code.length, 0);
        assertTrue(_registryVerifyReverts(alicePk, hex"deadbeef"), "registry.verify should have reverted (bug)");
        assertTrue(_isValidSignatureReverts(seal, alicePk, hex"deadbeef"), "isValidSignature should have reverted");
    }

    /// Fail-closed: none of this lets a bad signature through. execute() still reverts.
    function test_failsClosed_executeStillRejects() public {
        Seal seal = _aliceSeal();
        _install(address(new BuggyAdapter(falcon, 1)));
        Seal.Call[] memory c = _call(bob, 0, "");
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        vm.expectRevert();
        seal.execute(c, deadline, 0, alicePk, hex"deadbeef");
        assertEq(seal.nonce(), 0);
    }
}
