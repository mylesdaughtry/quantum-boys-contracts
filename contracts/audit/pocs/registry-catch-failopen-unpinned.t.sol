// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";
import {MockPQVerifier} from "../mocks/MockPQVerifier.sol";

/// TEST ONLY. Shaped like the planned ETHFALCON adapter: it answers correctly for well-formed
/// (40-byte) signatures and REVERTS on malformed input (wrong length / bad encoding), the way
/// ZKNox's verifier and any abi.decode-based adapter do. The registry's known-answer test only
/// feeds well-formed signatures (the stored one, and a copy with byte 1 flipped), so this
/// verifier passes the KAT and can become the live Falcon verifier.
contract StrictLengthFalcon is IPQVerifier {
    MockPQVerifier public immutable inner;

    constructor(MockPQVerifier inner_) {
        inner = inner_;
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        require(signature.length == 40, "malformed signature");
        return inner.verify(publicKey, message, signature);
    }
}

/// Claim "registry-catch-failopen-unpinned".
///
/// The reviewer says: nothing in the suite runs the `catch { return false; }` branch of
/// VerifierRegistry._call, so flipping it to `catch { return true; }` (mutant R34) survives every
/// test, and with a verifier that reverts on malformed input that flip is a universal forgery.
///
/// Findings when this was checked:
///   * The REAL code is fail-closed. Every test below passes on it: a 1-byte "signature" cannot
///     move a sealed Boy, pass ERC-1271, or create a Seal.
///   * The existing 61 tests (and the 256-run invariants) all still pass when the catch is flipped
///     to `return true`, because:
///       - MockPQVerifier never reverts, so test_verify_neverReverts never reaches the catch;
///       - the RevertingVerifier cases (constructor and propose) are rejected by the KAT either
///         way: with catch=false the positive check fails, with catch=true the negative checks fail.
///   * Under that mutant, every test in this file FAILS (the Boy moves to the attacker, ERC-1271
///     says "valid", a Seal is created for a key the attacker does not hold). So this file is
///     also the missing regression test that pins the fail-closed behaviour.
contract RegistryCatchFailOpenPoC is Base {
    Seal council;
    bytes councilPk = bytes("council falcon");
    address attacker = makeAddr("attacker");
    StrictLengthFalcon strict;

    function setUp() public override {
        super.setUp();
        council = _sealFor(councilPk, bytes("council backup"));
        registry.setGovernor(address(council));

        // Install the strict (reverting-on-malformed) Falcon verifier through the real path:
        // governor proposal (KAT runs), 30-day timelock, permissionless activate (KAT runs again).
        strict = new StrictLengthFalcon(falcon);
        VerifierRegistry.KnownAnswer memory none;
        _exec(
            council,
            councilPk,
            _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, address(strict), none))),
            0
        );
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), address(strict), "strict verifier passed the KAT and is live");
        if (vm.getBlockTimestamp() < mintStart) vm.warp(mintStart);
    }

    /// The precondition the claim relies on: a verifier that reverts on malformed input passes the
    /// KAT, so the registry's catch branch is the only thing standing between a malformed
    /// signature and "valid".
    function test_strictVerifier_reverts_onMalformed_but_registryFailsClosed() public {
        vm.expectRevert(bytes("malformed signature"));
        strict.verify(alicePk, bytes("anything"), hex"00");

        assertFalse(registry.verify(FALCON, alicePk, bytes("anything"), hex"00"), "malformed signature accepted");
        assertFalse(registry.verify(FALCON, alicePk, bytes("anything"), ""), "empty signature accepted");
    }

    /// The exploit in the claim, step by step, against the real code: a sealed Boy cannot be moved
    /// with a 1-byte "signature" even though the owner's public key is public.
    function test_execute_malformedSignature_cannotMoveSealedBoy() public {
        Seal s = _aliceSeal(); // created with a well-formed possession signature
        _mint(address(s), 1);
        assertTrue(boys.isSealed(1));

        // The honest owner path still works with the strict verifier (proves it is wired in).
        _exec(s, alicePk, _call(bob, 0, ""), 0);
        assertEq(s.nonce(), 1);

        Seal.Call[] memory calls = _call(
            address(boys), 0, abi.encodeWithSignature("transferFrom(address,address,uint256)", address(s), attacker, 1)
        );
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        vm.prank(attacker);
        try s.execute(calls, deadline, 0, alicePk, hex"00") {} catch {}

        assertEq(boys.ownerOf(1), address(s), "sealed Boy moved with a 1-byte signature");
        assertEq(s.nonce(), 1, "forged execute consumed a nonce");
    }

    /// ERC-1271: a malformed Falcon signature must not be reported as valid (marketplace orders).
    function test_isValidSignature_malformedSignature_rejected() public {
        Seal s = _aliceSeal();
        bytes4 r = s.isValidSignature(keccak256("list Boy #1 for 0 ETH"), abi.encode(alicePk, hex"00"));
        assertEq(r, bytes4(0xffffffff), "ERC-1271 accepted a 1-byte signature");
    }

    /// createSeal: proof of possession with a malformed signature must not register a Seal.
    function test_createSeal_malformedPossession_rejected() public {
        bytes memory victimPk = bytes("someone else's falcon key");
        bytes32 bh = keccak256("backup");
        address predicted = factory.sealAddress(keccak256(victimPk), SLH, bh);
        vm.prank(attacker);
        try factory.createSeal(victimPk, SLH, bh, hex"00") {} catch {}
        assertFalse(factory.isSeal(predicted), "Seal created without proof of possession");
    }
}
