// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";
import {MockPQVerifier} from "../mocks/MockPQVerifier.sol";

/// An honest-looking adapter with a regression: it delegates to the real (mock) Falcon verifier,
/// but rejects 32-byte messages (a length / prehash mix-up). Every Seal signs a 32-byte digest;
/// the registry's single known answer has a 20-byte message, so it passes the known-answer test.
contract LengthBuggyFalcon is IPQVerifier {
    IPQVerifier immutable inner;

    constructor(IPQVerifier inner_) {
        inner = inner_;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        if (m.length == 32) return false;
        return inner.verify(pk, m, s);
    }
}

/// A verifier that only accepts the stored known answer, copied from registry.knownAnswer(FALCON).
contract KatOnlyVerifier is IPQVerifier {
    bytes32 immutable katHash;

    constructor(VerifierRegistry.KnownAnswer memory k) {
        katHash = keccak256(abi.encode(k.publicKey, k.message, k.signature));
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        return keccak256(abi.encode(pk, m, s)) == katHash;
    }
}

contract BadFalconVerifierFreezesEverythingPoC is Base {
    Seal council; // the governor, a Seal as VerifierRegistry's docs intend
    bytes councilPk = bytes("council falcon");
    bytes councilBackupPk = bytes("council backup");
    Seal aliceSeal;

    function setUp() public override {
        super.setUp();
        council = _sealFor(councilPk, councilBackupPk);
        registry.setGovernor(address(council));

        // Alice mints a Boy straight into her Seal and keeps 1 ETH there too.
        aliceSeal = _aliceSeal();
        _mint(address(aliceSeal), 1);
        vm.deal(address(aliceSeal), 1 ether);
        assertTrue(boys.isSealed(1));
    }

    function _proposeAndActivate(address next) internal {
        VerifierRegistry.KnownAnswer memory none;
        _exec(council, councilPk, _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, next, none))), 0);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.prank(bob); // anyone can activate
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), next);
    }

    /// Backup recovery for `seal`: startRecovery (SLH-DSA, works), wait 7 days, finishRecovery (Falcon, fails).
    function _recoveryFails(Seal seal, bytes memory backupPk, bytes memory newPk) internal {
        bytes32 digest = seal.recoveryDigest(keccak256(newPk), seal.recoveryNonce());
        seal.startRecovery(keccak256(newPk), backupPk, slh.sign(backupPk, abi.encodePacked(digest)));
        assertEq(seal.pendingKeyHash(), keccak256(newPk));
        vm.warp(vm.getBlockTimestamp() + 7 days + 1);
        bytes memory pop = _possession(seal, newPk); // a correct Falcon possession proof
        vm.expectRevert(Seal.BadSignature.selector);
        seal.finishRecovery(newPk, pop);
    }

    function _assertFrozen(address badVerifier) internal {
        // 1) Alice cannot move her Boy out of her Seal (a correct Falcon signature is rejected).
        Seal.Call[] memory unseal =
            _call(address(boys), 0, abi.encodeWithSignature("transferFrom(address,address,uint256)", address(aliceSeal), alice, 1));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(aliceSeal, alicePk, unseal, deadline, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        aliceSeal.execute(unseal, deadline, 0, alicePk, sig);

        // ...nor her ETH.
        Seal.Call[] memory pay = _call(alice, 1 ether, "");
        sig = _signExec(aliceSeal, alicePk, pay, deadline, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        aliceSeal.execute(pay, deadline, 0, alicePk, sig);

        // ERC-1271 (marketplace orders) is dead too.
        bytes32 order = keccak256("order");
        bytes memory osig = falcon.sign(alicePk, abi.encodePacked(aliceSeal.erc1271Digest(order)));
        assertEq(aliceSeal.isValidSignature(order, abi.encode(alicePk, osig)), bytes4(0xffffffff));

        // 2) Her backup key (the "safety net") can start a recovery but never finish it.
        _recoveryFails(aliceSeal, aliceBackupPk, bytes("alice new falcon"));

        // 3) The governor cannot propose the fix: its own execute needs the broken verifier.
        MockPQVerifier good = new MockPQVerifier("falcon");
        VerifierRegistry.KnownAnswer memory none;
        Seal.Call[] memory fix =
            _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, address(good), none)));
        deadline = vm.getBlockTimestamp() + 1 hours;
        sig = _signExec(council, councilPk, fix, deadline, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        council.execute(fix, deadline, 0, councilPk, sig);
        // ...and the governor's own backup recovery fails the same way.
        _recoveryFails(council, councilBackupPk, bytes("council new falcon"));

        // 4) No new Seals can be made.
        bytes memory pk = bytes("carol falcon");
        bytes32 bk = keccak256("carol backup");
        bytes memory csig = falcon.sign(pk, abi.encodePacked(factory.createDigest(keccak256(pk), SLH, bk)));
        vm.expectRevert(bytes4(keccak256("BadSignature()")));
        factory.createSeal(pk, SLH, bk, csig);

        // Final state: the bad verifier is still installed and nothing has moved.
        assertEq(registry.verifierOf(FALCON), badVerifier);
        (address pNext,) = registry.pending(FALCON);
        assertEq(pNext, address(0));
        assertEq(boys.ownerOf(1), address(aliceSeal));
        assertTrue(boys.isSealed(1));
        assertEq(address(aliceSeal).balance, 1 ether);
        assertEq(aliceSeal.nonce(), 0);
        assertEq(aliceSeal.keyHash(), keccak256(alicePk));
    }

    /// An honest regression (rejects 32-byte messages) passes the KAT at propose and activate,
    /// then freezes every Seal, the governor included, with no way back.
    function test_lengthBuggyAdapter_freezesEverythingForever() public {
        LengthBuggyFalcon buggy = new LengthBuggyFalcon(IPQVerifier(address(falcon)));
        _proposeAndActivate(address(buggy));
        _assertFrozen(address(buggy));
    }

    /// A deliberately KAT-only verifier (governor ransom/sabotage) passes the registry's checks too.
    function test_katOnlyVerifier_passesRegistry_andFreezesEverything() public {
        KatOnlyVerifier katOnly = new KatOnlyVerifier(registry.knownAnswer(FALCON));
        _proposeAndActivate(address(katOnly));
        _assertFrozen(address(katOnly));
    }
}
