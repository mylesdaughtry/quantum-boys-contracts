// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";

/// Finding "execute-deadline-unpinned" (test adequacy, not a bug in the deployed code).
///
/// The real Seal DOES sign the deadline (Seal.sol:129). The finding is that no test would notice
/// if a future edit dropped it (mutant S20). Running the whole suite (61 tests) against S20
/// passes 61/61; this file shows why, and what S20 would allow.
///
/// SealS20 below is Seal's execute/executeDigest copied verbatim, with S20 applied: `deadline`
/// removed from the executeDigest encoding. Same storage layout as Seal (keyHash slot 0,
/// nonce slot 3), so it can be etched over a live Seal and keep its key and nonce.
contract SealS20 {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint8 public constant FALCON = 1;
    bytes32 internal constant EXECUTE_TAG = keccak256("QB-SEAL-v1:execute");

    VerifierRegistry public immutable registry;

    bytes32 public keyHash;
    uint8 public backupAlg;
    bytes32 public backupKeyHash;
    uint256 public nonce;
    uint256 public recoveryNonce;
    bytes32 public pendingKeyHash;
    uint64 public recoveryReadyAt;

    error Expired();
    error WrongKey();
    error BadSignature();
    error CallFailed(uint256 index, bytes reason);
    error FeeFailed();

    constructor(VerifierRegistry registry_) {
        registry = registry_;
    }

    function execute(
        Call[] calldata calls,
        uint256 deadline,
        uint256 relayerFee,
        bytes calldata publicKey,
        bytes calldata signature
    ) external returns (bytes[] memory results) {
        if (block.timestamp > deadline) revert Expired();
        if (keccak256(publicKey) != keyHash) revert WrongKey();
        uint256 n = nonce;
        bytes32 digest = executeDigest(calls, deadline, relayerFee, n);
        if (!registry.verify(FALCON, publicKey, abi.encodePacked(digest), signature)) revert BadSignature();
        nonce = n + 1;

        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert CallFailed(i, ret);
            results[i] = ret;
        }
        if (relayerFee != 0) {
            (bool paid,) = msg.sender.call{value: relayerFee}("");
            if (!paid) revert FeeFailed();
        }
    }

    // MUTANT S20: `deadline` no longer in the encoding.
    function executeDigest(Call[] calldata calls, uint256, /* deadline */ uint256 relayerFee, uint256 nonce_)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(EXECUTE_TAG, block.chainid, address(this), nonce_, keccak256(abi.encode(calls)), relayerFee)
        );
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }
}

contract ExecuteDeadlineUnpinnedPoC is Base {
    address buyer = makeAddr("buyer");

    /// Alice's Seal holding Boy #1. If `mutate`, the Seal's code is swapped for S20 in place.
    function _setup(bool mutate) internal returns (Seal seal) {
        seal = _aliceSeal();
        _mint(address(seal), 1);
        assertTrue(boys.isSealed(1));
        if (mutate) {
            SealS20 m = new SealS20(registry);
            vm.etch(address(seal), address(m).code);
            assertEq(seal.keyHash(), keccak256(alicePk)); // key and nonce survive the swap
        }
    }

    /// 1) The suite's only expiry test (Seal.t.sol test_execute_expires) passes unchanged on S20:
    ///    it keeps the signed deadline and only moves the clock, so the Expired check alone
    ///    makes it pass. That is why S20 survives.
    function test_existingExpiryTestIsBlindToS20() public {
        Seal seal = _setup(true);
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(seal), buyer, 1)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.warp(deadline + 1);
        vm.expectRevert(SealS20.Expired.selector);
        seal.execute(calls, deadline, 0, alicePk, sig);
    }

    /// 2) What S20 would allow: Alice signs a 10-minute sale of Boy #1; the relayer sits on it
    ///    and, 30 days later, submits it with a fresh deadline. The sealed Boy moves.
    function test_S20_lateRelayMovesSealedBoy() public {
        Seal seal = _setup(true);
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(seal), buyer, 1)));
        uint256 signedDeadline = vm.getBlockTimestamp() + 10 minutes;
        bytes memory sig = _signExec(seal, alicePk, calls, signedDeadline, 0);

        vm.warp(signedDeadline + 30 days);
        uint256 forgedDeadline = vm.getBlockTimestamp() + 1;
        vm.prank(relayer);
        seal.execute(calls, forgedDeadline, 0, alicePk, sig);

        assertEq(boys.ownerOf(1), buyer); // bad outcome under S20
    }

    /// 3) Control on the REAL Seal (the "killer" test the suite is missing): the same late relay
    ///    is rejected, because the deadline is signed. Fails on S20, passes on today's code.
    function test_realSeal_rejectsLongerDeadlineThanSigned() public {
        Seal seal = _setup(false);
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(seal), buyer, 1)));
        uint256 signedDeadline = vm.getBlockTimestamp() + 10 minutes;
        bytes memory sig = _signExec(seal, alicePk, calls, signedDeadline, 0);

        vm.warp(signedDeadline + 30 days);
        uint256 forgedDeadline = vm.getBlockTimestamp() + 1;
        vm.prank(relayer);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, forgedDeadline, 0, alicePk, sig);

        assertEq(boys.ownerOf(1), address(seal));
    }
}
