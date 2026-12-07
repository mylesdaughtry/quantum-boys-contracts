// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";

/// Claim "domain-separation-fields-unpinned": the replays it describes (cross-chain 1271, cross-chain
/// and cross-Seal recovery, cross-chain possession and create) would only work if block.chainid or
/// address(this) were dropped from a digest. These tests try each replay against the REAL code and
/// expect it to be refused; they also pin every digest to an independent recomputation. On the
/// shipped code all pass (no replay). Each mutant named in the claim makes at least one of them fail.
contract DomainSeparationFieldsTest is Base {
    uint256 internal homeChain;
    uint256 internal constant OTHER_CHAIN = 10; // e.g. an L2 where the same factory address exists

    Seal internal sealA;

    function setUp() public override {
        super.setUp();
        homeChain = block.chainid; // read once, before any vm.chainId (via_ir caching)
        sealA = _aliceSeal();
    }

    // ------------------------------------------------------------ replays the claim describes

    /// S26: a 1271 approval signed for the home chain is presented on another chain.
    function test_kill_1271_boundToChain() public {
        bytes32 orderHash = keccak256("an OpenSea order");
        bytes memory sig = falcon.sign(alicePk, abi.encodePacked(sealA.erc1271Digest(orderHash)));
        bytes memory blob = abi.encode(alicePk, sig);
        assertEq(sealA.isValidSignature(orderHash, blob), IERC1271.isValidSignature.selector, "valid at home");

        vm.chainId(OTHER_CHAIN);
        assertEq(sealA.isValidSignature(orderHash, blob), bytes4(0xffffffff), "home-chain approval refused elsewhere");
        vm.chainId(homeChain);
    }

    /// 1271 approval for Seal A is presented to Seal B with the same Falcon key (different backup).
    function test_kill_1271_boundToSeal() public {
        Seal sealB = _sealFor(alicePk, bytes("alice second backup"));
        bytes32 orderHash = keccak256("an OpenSea order");
        bytes memory sig = falcon.sign(alicePk, abi.encodePacked(sealA.erc1271Digest(orderHash)));
        assertEq(sealB.isValidSignature(orderHash, abi.encode(alicePk, sig)), bytes4(0xffffffff));
    }

    /// S44: a recovery start signed for the home chain is replayed on another chain.
    function test_kill_recovery_boundToChain() public {
        bytes32 nk = keccak256("thief falcon");
        bytes memory sig = slh.sign(aliceBackupPk, abi.encodePacked(sealA.recoveryDigest(nk, 0)));
        vm.chainId(OTHER_CHAIN);
        vm.expectRevert(Seal.BadSignature.selector);
        sealA.startRecovery(nk, aliceBackupPk, sig);
        vm.chainId(homeChain);
        assertEq(sealA.pendingKeyHash(), bytes32(0));
    }

    /// S45: alice uses one SLH-DSA backup for two Seals. A recovery started on A is replayed on B.
    function test_kill_recovery_boundToSeal() public {
        Seal sealB = _sealFor(bytes("alice second falcon"), aliceBackupPk);
        assertEq(sealB.backupKeyHash(), sealA.backupKeyHash(), "shared backup");
        assertEq(sealB.recoveryNonce(), sealA.recoveryNonce(), "same recovery nonce");

        bytes32 nk = keccak256("alice replacement falcon");
        bytes memory sig = slh.sign(aliceBackupPk, abi.encodePacked(sealA.recoveryDigest(nk, 0)));
        sealA.startRecovery(nk, aliceBackupPk, sig); // legit on A

        vm.expectRevert(Seal.BadSignature.selector);
        sealB.startRecovery(nk, aliceBackupPk, sig); // replay on B
        assertEq(sealB.pendingKeyHash(), bytes32(0), "Seal B not put into recovery");
    }

    /// S55: a possession proof made for the home chain is replayed on another chain.
    function test_kill_possession_boundToChain() public {
        bytes memory newPk = bytes("alice replacement falcon");
        bytes memory homePop = _possession(sealA, newPk);

        vm.chainId(OTHER_CHAIN);
        bytes memory rec = slh.sign(aliceBackupPk, abi.encodePacked(sealA.recoveryDigest(keccak256(newPk), 0)));
        sealA.startRecovery(keccak256(newPk), aliceBackupPk, rec);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.expectRevert(Seal.BadSignature.selector);
        sealA.finishRecovery(newPk, homePop);
        vm.chainId(homeChain);
    }

    /// A possession proof made for Seal A is replayed on Seal B.
    function test_kill_possession_boundToSeal() public {
        Seal sealB = _sealFor(bytes("alice second falcon"), aliceBackupPk);
        bytes memory newPk = bytes("alice replacement falcon");
        bytes memory popForA = _possession(sealA, newPk);
        bytes memory rec = slh.sign(aliceBackupPk, abi.encodePacked(sealB.recoveryDigest(keccak256(newPk), 0)));
        sealB.startRecovery(keccak256(newPk), aliceBackupPk, rec);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.expectRevert(Seal.BadSignature.selector);
        sealB.finishRecovery(newPk, popForA);
    }

    /// F10: a createSeal possession signature made for the home chain is replayed on another chain.
    function test_kill_factory_createBoundToChain() public {
        bytes memory pk = bytes("carol falcon");
        bytes32 bh = keccak256("carol backup");
        bytes memory sig = falcon.sign(pk, abi.encodePacked(factory.createDigest(keccak256(pk), SLH, bh)));
        vm.chainId(OTHER_CHAIN);
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(pk, SLH, bh, sig);
        vm.chainId(homeChain);
    }

    // ------------------------------------------------------------ golden digests

    function test_kill_golden_otherDigests() public view {
        bytes32 h = keccak256("x");
        bytes32 k = keccak256("k");
        address s = address(sealA);
        assertEq(sealA.erc1271Digest(h), keccak256(abi.encode(keccak256("QB-SEAL-v1:erc1271"), homeChain, s, h)));
        assertEq(sealA.recoveryDigest(k, 7), keccak256(abi.encode(keccak256("QB-SEAL-v1:recover"), homeChain, s, uint256(7), k)));
        assertEq(sealA.possessionDigest(k), keccak256(abi.encode(keccak256("QB-SEAL-v1:possession"), homeChain, s, k)));
        Seal.Call[] memory c = _call(address(0xBEEF), 1, hex"1234");
        assertEq(
            sealA.executeDigest(c, 11, 12, 13),
            keccak256(abi.encode(keccak256("QB-SEAL-v1:execute"), homeChain, s, uint256(13), keccak256(abi.encode(c)), uint256(11), uint256(12)))
        );
    }

    function test_kill_golden_factory() public view {
        bytes32 k = keccak256("k");
        bytes32 b = keccak256("b");
        assertEq(
            factory.createDigest(k, SLH, b),
            keccak256(abi.encode(keccak256("QB-SEAL-v1:create"), homeChain, address(factory), factory.sealAddress(k, SLH, b), k, SLH, b))
        );
    }
}
