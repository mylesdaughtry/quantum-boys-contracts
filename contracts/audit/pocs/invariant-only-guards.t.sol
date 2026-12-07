// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

// PoC for "invariant-only-guards": nine security checks have no unit test in test/ (or in the
// canary's own test/). The only thing that catches their removal is the audit/ invariant harness,
// which `forge test` does not run.
//
// HOW THE CLAIM WAS PROVEN (verifier's mutation run, on a copy of the project):
// each mutant below was applied on its own to src/, then the project's own suites were run
// (`forge test` in contracts/: 61 tests; `forge test` in canary/: 27 tests). Every mutant SURVIVED:
//
//   S16  Seal.sol:129             drop block.chainid from executeDigest      -> 61/61 pass
//   S27  Seal.sol:144             drop address(this) from erc1271Digest      -> 61/61 pass
//   S33  Seal.sol:162             drop `registry.verifierOf(alg) == 0` check -> 61/61 pass
//   S42  Seal.sol:32              RECOVERY_DELAY 7 days -> 1 days            -> 61/61 pass
//   S56  Seal.sol:211             drop address(this) from possessionDigest   -> 61/61 pass
//   S57  Seal.sol:211             drop keyHash_ from possessionDigest        -> 61/61 pass
//   S59  Seal.sol:221             _clearRecovery keeps recoveryReadyAt       -> 61/61 pass
//   R16  VerifierRegistry.sol:24  TIMELOCK 30 days -> 1 days                 -> 61/61 pass
//   C23  QuantumBoysCanary.sol:243 payout keeps r.bounty                     -> 61/61 and 27/27 pass
//
// The tests in this file PASS on the current code and each one FAILS on its mutant (checked one
// mutant at a time, with this file in test/poc/). So they are the missing unit tests: moving them
// into test/ closes the gap without the 4-minute invariant run.
//
// Runner used (perl substitution on a copy, run suites, restore):
//   cp F F.orig; perl -0pi -e 's/<from>/<to>/' F; (cd contracts && forge test --force); (cd canary && forge test --force); mv F.orig F
// Use --force: Forge's cache can miss a change to ../canary (outside the contracts root) and
// silently test a stale build. With this file in test/poc/, each mutant fails exactly its own
// test below and the other 61 contracts tests still pass (69/70).
//
// Run: forge test --match-path test/poc/invariant-only-guards.t.sol -vv

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {MockPQVerifier} from "../mocks/MockPQVerifier.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";

contract InvariantOnlyGuardsPoC is Base {
    Seal seal;
    Seal twin; // same Falcon key as `seal`, different backup: a different Seal address

    function setUp() public override {
        super.setUp();
        seal = _aliceSeal();
        twin = _sealFor(alicePk, bytes("another backup"));
        vm.deal(address(seal), 10 ether);
    }

    function _startRecovery(Seal s, bytes memory newPk) internal {
        bytes32 digest = s.recoveryDigest(keccak256(newPk), s.recoveryNonce());
        bytes memory sig = slh.sign(aliceBackupPk, abi.encodePacked(digest));
        s.startRecovery(keccak256(newPk), aliceBackupPk, sig);
    }

    // ------------------------------------------------------------------ S16

    /// A signed action is for one chain. Same Seal address, same nonce, other chain id: refused.
    /// (The cross-chain replay of the claim: factory recreated at the same address on an L2.)
    function test_S16_execute_boundToChain() public {
        vm.chainId(1);
        Seal.Call[] memory calls = _call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0); // signed on chain 1, nonce 0
        bytes32 d1 = seal.executeDigest(calls, deadline, 0, 0);

        vm.chainId(10); // "the L2": same Seal address, nonce still 0
        assertTrue(seal.executeDigest(calls, deadline, 0, 0) != d1, "executeDigest ignores chain id");
        uint256 bobBefore = bob.balance;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, deadline, 0, alicePk, sig);
        assertEq(bob.balance, bobBefore);
    }

    // ------------------------------------------------------------------ S27

    /// An ERC-1271 approval given by one Seal must not count for another Seal with the same key.
    function test_S27_erc1271_boundToSeal() public view {
        bytes32 orderHash = keccak256("a marketplace order");
        bytes memory sig = abi.encode(alicePk, falcon.sign(alicePk, abi.encodePacked(seal.erc1271Digest(orderHash))));
        assertEq(seal.isValidSignature(orderHash, sig), IERC1271.isValidSignature.selector);
        assertEq(twin.isValidSignature(orderHash, sig), bytes4(0xffffffff), "1271 signature valid on another Seal");
    }

    // ------------------------------------------------------------------ S33

    /// A backup on an algorithm with no verifier could never start a recovery: refused.
    function test_S33_setBackup_rejectsAlgWithoutVerifier() public {
        assertEq(registry.verifierOf(MLDSA), address(0));
        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (MLDSA, keccak256("b"))));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadBackup.selector))
        );
        seal.execute(calls, deadline, 0, alicePk, sig);
        assertEq(seal.backupAlg(), SLH);
    }

    // ------------------------------------------------------------------ S42

    /// A stolen backup key must wait the full 7 days: one second short is still too early.
    function test_S42_recovery_fullSevenDays() public {
        bytes memory thiefPk = bytes("thief falcon");
        uint256 t0 = vm.getBlockTimestamp();
        _startRecovery(seal, thiefPk);
        assertEq(seal.recoveryReadyAt(), t0 + 7 days, "recovery delay is not 7 days");

        bytes memory pop = _possession(seal, thiefPk);
        vm.warp(t0 + 7 days - 1);
        vm.expectRevert(Seal.RecoveryNotReady.selector);
        seal.finishRecovery(thiefPk, pop);
        assertEq(seal.keyHash(), keccak256(alicePk));

        vm.warp(t0 + 7 days);
        seal.finishRecovery(thiefPk, pop);
        assertEq(seal.keyHash(), keccak256(thiefPk));
    }

    // ------------------------------------------------------------------ S56

    /// A proof of possession made for one Seal must not work on another.
    function test_S56_possession_boundToSeal() public {
        bytes memory newPk = bytes("alice new falcon");
        bytes memory popForSeal = _possession(seal, newPk);
        Seal.Call[] memory calls = _call(address(twin), 0, abi.encodeCall(Seal.rotateKey, (newPk, popForSeal)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(twin, alicePk, calls, deadline, 0);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadSignature.selector))
        );
        twin.execute(calls, deadline, 0, alicePk, sig);
        assertEq(twin.keyHash(), keccak256(alicePk));
    }

    // ------------------------------------------------------------------ S57

    /// A proof of possession names the key it proves: a signature over another key's digest fails.
    function test_S57_possession_boundToKey() public {
        bytes memory newPk = bytes("alice new falcon");
        bytes memory wrongPop =
            falcon.sign(newPk, abi.encodePacked(seal.possessionDigest(keccak256("some other key"))));
        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, wrongPop)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadSignature.selector))
        );
        seal.execute(calls, deadline, 0, alicePk, sig);
        assertEq(seal.keyHash(), keccak256(alicePk));
    }

    // ------------------------------------------------------------------ S59

    /// Cancelling or finishing a recovery clears all of it, the clock included.
    function test_S59_clearRecovery_zeroesReadyAt() public {
        _startRecovery(seal, bytes("thief falcon"));
        assertTrue(seal.recoveryReadyAt() != 0);
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ())), 0);
        assertEq(seal.pendingKeyHash(), bytes32(0));
        assertEq(seal.recoveryReadyAt(), 0, "cancel left recoveryReadyAt set");

        bytes memory newPk = bytes("alice replacement falcon");
        _startRecovery(seal, newPk);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(newPk, _possession(seal, newPk));
        assertEq(seal.recoveryReadyAt(), 0, "finish left recoveryReadyAt set");
    }

    // ------------------------------------------------------------------ R16

    /// A new verifier waits the full 30 days: one second short is still too early.
    function test_R16_registry_fullThirtyDays() public {
        bytes memory councilPk = bytes("council falcon");
        Seal council = _sealFor(councilPk, bytes("council backup"));
        registry.setGovernor(address(council));

        MockPQVerifier next = new MockPQVerifier("falcon");
        VerifierRegistry.KnownAnswer memory none;
        uint256 t0 = vm.getBlockTimestamp();
        _exec(council, councilPk, _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, address(next), none))), 0);
        (, uint64 readyAt) = registry.pending(FALCON);
        assertEq(readyAt, t0 + 30 days, "timelock is not 30 days");

        vm.warp(t0 + 30 days - 1);
        vm.expectRevert(VerifierRegistry.TooEarly.selector);
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), address(falcon));

        vm.warp(t0 + 30 days);
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), address(next));
    }

    // ------------------------------------------------------------------ C23

    /// After a payout, the rung's recorded bounty is zero (the canary's books match its balance).
    function test_C23_payout_zeroesBounty() public {
        canary.deposit{value: 1 ether}(1);
        _breakRung(1);
        vm.warp(vm.getBlockTimestamp() + canary.CONTEST_PERIOD());
        canary.payout(1);
        assertEq(canary.rungInfo(1).bounty, 0, "paid rung still shows a bounty");
        assertEq(address(canary).balance, 0);
    }
}
