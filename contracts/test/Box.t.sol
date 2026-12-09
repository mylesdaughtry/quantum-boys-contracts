// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Vm} from "forge-std/Vm.sol";
import {Base} from "./Base.t.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";
import {Seal} from "../src/seal/Seal.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {TokenGrabber} from "./ReviewV2.t.sol";

/// Queues someone else's signed order, then refuses the relayer fee.
contract FeeRefuser {
    function queue(Seal seal, Seal.Call[] calldata calls, Seal.Terms calldata terms, bytes calldata pk, bytes calldata sig)
        external
    {
        seal.queue(calls, terms, pk, sig);
    }

    receive() external payable {
        revert("no thanks");
    }
}

/// The box (2026-12-05). An order signed by the main key alone waits ORDER_DELAY (3 days) before it
/// can run. While it waits the main key can tear it up, the backup key can sound the alarm (which
/// kills it and shuts the main key out), and a freeze of the main key's verifier (by canary proof) jails it.
/// Both keys together skip the box.
contract BoxTest is Base {
    address thief = makeAddr("thief");

    function _move(Seal seal, uint256 id, address to) internal view returns (Seal.Call[] memory) {
        return _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), to, id)));
    }

    function _alarm(Seal seal) internal {
        seal.lockdown(aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.lockdownDigest()));
    }

    function _cancelSig(Seal seal, bytes memory pk, bytes32 id) internal view returns (bytes memory) {
        return _sign(address(falcon), pk, seal.cancelOrderDigest(id));
    }

    // ------------------------------------------------------------ the wait

    function test_order_waitsItsFullDelay_thenAnyoneRunsIt() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, alice));
        Seal.Order memory o = seal.orders(q.id);
        assertEq(o.readyAt, vm.getBlockTimestamp() + 3 days);
        assertEq(o.queuedBy, relayer);
        assertEq(seal.nonce(), 1, "the nonce is spent when the order is queued");
        assertEq(seal.runs(), 0);

        vm.expectRevert(Seal.OrderNotReady.selector);
        _run(seal, q);
        vm.warp(o.readyAt - 1);
        vm.expectRevert(Seal.OrderNotReady.selector);
        _run(seal, q);
        assertEq(boys.ownerOf(1), address(seal));

        vm.warp(o.readyAt);
        vm.prank(makeAddr("anyone"));
        _run(seal, q);
        assertEq(boys.ownerOf(1), alice);
        assertEq(seal.runs(), 1);
        assertEq(seal.orders(q.id).readyAt, 0);
        vm.expectRevert(Seal.NoOrder.selector);
        _run(seal, q);
    }

    /// A relayer fee is only paid when the order runs, so a thief can't drain a Seal's ETH through
    /// fees on orders that never run.
    function test_order_feePaidOnlyWhenItRuns() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        Queued memory q = _queue(seal, alicePk, _call(bob, 0.5 ether, ""), 0.1 ether);
        assertEq(relayer.balance, 0, "nothing paid at queue time");
        _alarm(seal);
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(Seal.NoOrder.selector);
        _run(seal, q);
        assertEq(address(seal).balance, 1 ether, "not a wei left the Seal");
        assertEq(relayer.balance, 0);
    }

    /// Whoever queues an order is paid when it runs. Someone who grabs a signed order and queues
    /// it from a contract that refuses ETH can't make it unrunnable: it runs, unpaid, and the fee
    /// stays in the Seal. A Seal that can't afford the fee doesn't run.
    function test_order_payeeThatRefusesTheFee_cantBlockIt() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        vm.deal(address(seal), 0.1 ether);
        Seal.Call[] memory calls = _move(seal, 1, alice);
        Seal.Terms memory terms = _terms(0.1 ether);
        bytes memory sig = _signExec(seal, alicePk, calls, terms);
        FeeRefuser griefer = new FeeRefuser();
        griefer.queue(seal, calls, terms, alicePk, sig);
        assertEq(seal.orders(seal.executeDigest(calls, terms, 0)).queuedBy, address(griefer));

        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.deal(address(seal), 0.05 ether);
        vm.expectRevert(Seal.FeeFailed.selector);
        seal.run(calls, terms, 0);
        vm.deal(address(seal), 0.1 ether);
        seal.run(calls, terms, 0);
        assertEq(boys.ownerOf(1), alice);
        assertEq(address(seal).balance, 0.1 ether, "the unpaid fee stayed in the Seal");
    }

    // ------------------------------------------------------------ the main key undoes a mistake

    function test_cancelOrder_mainKeyTearsItUp() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, bob));

        bytes memory wrongOrder = _cancelSig(seal, alicePk, bytes32(uint256(q.id) ^ 1));
        bytes memory byBackup = _sign(address(slh), aliceBackupPk, seal.cancelOrderDigest(q.id));
        bytes memory noSuch = _cancelSig(seal, alicePk, keccak256("no such order"));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.cancelOrder(q.id, alicePk, wrongOrder);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.cancelOrder(q.id, aliceBackupPk, byBackup);
        vm.expectRevert(Seal.NoOrder.selector);
        seal.cancelOrder(keccak256("no such order"), alicePk, noSuch);

        vm.prank(makeAddr("watchtower"));
        seal.cancelOrder(q.id, alicePk, _cancelSig(seal, alicePk, q.id));
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(Seal.NoOrder.selector);
        _run(seal, q);
        assertEq(boys.ownerOf(1), address(seal));
    }

    // ------------------------------------------------------------ the main key is stolen

    /// The story the box is for. A thief has Alice's main key and Alice has only her backup key
    /// (her phone is gone). The thief's order waits; Alice sounds the alarm; the thief is shut out,
    /// even from cancelling her recovery; a week later she is back in with a new main key.
    function test_stolenMainKey_backupSoundsTheAlarm_andRecoveryWins() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 2);
        vm.deal(address(seal), 1 ether);

        // the thief queues the Boys and the ETH out
        Seal.Call[] memory loot = new Seal.Call[](3);
        loot[0] = _move(seal, 1, thief)[0];
        loot[1] = _move(seal, 2, thief)[0];
        loot[2] = Seal.Call(thief, 1 ether, "");
        Queued memory q = _queue(seal, alicePk, loot);

        // Alice sees it (her wallet app or a watchtower does) and sounds the alarm
        uint64 epochBefore = seal.epoch();
        _alarm(seal);
        assertTrue(seal.locked());
        assertEq(seal.epoch(), epochBefore + 1);

        // the thief's order is dead, and the thief can't queue another, nor cancel anything
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(Seal.NoOrder.selector);
        _run(seal, q);
        Seal.Terms memory t = _terms(0);
        bytes memory sig = _signExec(seal, alicePk, loot, t);
        vm.prank(thief);
        vm.expectRevert(Seal.Locked.selector);
        seal.queue(loot, t, alicePk, sig);

        // Alice starts a recovery onto a new main key; the thief can't cancel it
        bytes memory newPk = bytes("alice new phone key");
        Seal.Key memory nm = _key(address(falcon), newPk);
        Seal.Key memory none;
        uint64 rid = seal.recoveryId();
        seal.startRecovery(nm, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, rid)));
        bytes memory cancelSig = _sign(address(falcon), alicePk, seal.cancelDigest(rid));
        vm.prank(thief);
        vm.expectRevert(Seal.Locked.selector);
        seal.cancelRecoveryWithSignature(rid, alicePk, cancelSig);
        Seal.Call[] memory cancel = _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ()));
        t = _terms(0);
        sig = _signExec(seal, alicePk, cancel, t);
        vm.prank(thief);
        vm.expectRevert(Seal.Locked.selector);
        seal.queue(cancel, t, alicePk, sig);

        // a week later the new key is in and the lockdown is over
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(newPk, _possession(seal, address(falcon), newPk), "", "");
        assertFalse(seal.locked());
        assertEq(boys.ownerOf(1), address(seal));
        assertEq(boys.ownerOf(2), address(seal));
        assertEq(address(seal).balance, 1 ether);

        // the stolen key is dead; the new one works (through the box, as always)
        t = _terms(0);
        sig = _signExec(seal, alicePk, loot, t);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(loot, t, alicePk, sig);
        _exec(seal, newPk, _move(seal, 1, alice));
        assertEq(boys.ownerOf(1), alice);
    }

    /// The usual theft is a copy: Alice still has both keys. She doesn't need to wait for anything:
    /// one both-keys action swaps the main key, which kills the thief's order at once.
    function test_copiedMainKey_bothKeysWinInstantly() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, thief));

        bytes memory newPk = bytes("alice fresh key");
        Seal.Key memory nm = _key(address(falcon), newPk);
        _execBoth(
            seal,
            alicePk,
            aliceBackupPk,
            _call(address(seal), 0, abi.encodeCall(Seal.setMain, (nm, newPk, _possession(seal, address(falcon), newPk))))
        );
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(Seal.NoOrder.selector);
        _run(seal, q);
        assertEq(boys.ownerOf(1), address(seal));
    }

    // ------------------------------------------------------------ jail

    /// Someone proves Falcon's verifier broken. Orders already in the box can never run,
    /// and no new ones get in. Both keys together can't act at once either (anyone can forge the
    /// Falcon half now; audit run 3, QB-24): the way out is the backup key's recovery.
    function test_freeze_jailsQueuedOrders() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 2);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, thief));
        _freeze(address(falcon));
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(Seal.Untrusted.selector);
        _run(seal, q);
        vm.warp(q.terms.deadline);
        vm.expectRevert(Seal.Untrusted.selector);
        _run(seal, q);
        assertEq(boys.ownerOf(1), address(seal));

        Seal.Call[] memory out = _move(seal, 2, alice);
        Seal.Terms memory t = _terms(0);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(out, t, alicePk, hex"00", aliceBackupPk, hex"00");

        MockPQVerifier repaired = new MockPQVerifier("a fixed falcon verifier");
        _listAndWait(address(repaired), FALCON);
        bytes memory newPk = bytes("alice after the break");
        _recoverOnto(seal, aliceBackupPk, address(repaired), newPk);
        _execBoth(seal, newPk, aliceBackupPk, _move(seal, 2, alice));
        assertEq(boys.ownerOf(2), alice);
    }

    // ------------------------------------------------------------ the alarm

    function test_lockdown_needsTheBackupKey() public {
        Seal seal = _aliceSeal();
        bytes32 d = seal.lockdownDigest();
        bytes memory byMain = _sign(address(falcon), alicePk, d);
        bytes memory wrongVerifier = _sign(address(falcon), aliceBackupPk, d);
        bytes memory otherKey = _sign(address(slh), bytes("not the backup"), d);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(alicePk, byMain);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(aliceBackupPk, wrongVerifier);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(bytes("not the backup"), otherKey);
        assertFalse(seal.locked());
        // the alarm sounds once: a second one is refused while it holds (QB-6), and a used alarm
        // can't be replayed once it is lifted (it names the epoch)
        bytes memory alarm = _sign(address(slh), aliceBackupPk, d);
        seal.lockdown(aliceBackupPk, alarm);
        vm.expectRevert(Seal.AlreadyLocked.selector);
        seal.lockdown(aliceBackupPk, alarm);
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.endLockdown, ())));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(aliceBackupPk, alarm);
    }

    /// A false alarm (or one that has done its job) is lifted by both keys, instantly.
    function test_lockdown_bothKeysLiftIt_andStillWorkDuringIt() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 2);
        _alarm(seal);
        _execBoth(seal, alicePk, aliceBackupPk, _move(seal, 1, alice));
        assertEq(boys.ownerOf(1), alice, "both keys work during a lockdown");

        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.endLockdown, ())));
        assertFalse(seal.locked());
        _exec(seal, alicePk, _move(seal, 2, alice));
        assertEq(boys.ownerOf(2), alice);
    }

    /// The alarm moves the epoch, so the Seal's open listings die with it.
    function test_lockdown_killsListings() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (1, 1 ether, vm.getBlockTimestamp() + 30 days, boys.revealSeed() == 0))));
        _alarm(seal);
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.ListingExpired.selector);
        boys.buy{value: 1 ether}(1, bob);
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// If SLH-DSA's verifier were broken, anyone could sound Alice's alarm. That shuts her main
    /// key out (both keys still work) until someone proves the verifier broken; then the
    /// lockdown stops counting and no new alarm can be sounded.
    function test_forgedAlarm_liftsWhenTheBackupVerifierIsFrozen() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        // the forger signs with Alice's backup public key (the mock lets anyone, as a broken verifier would)
        bytes memory forged = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.prank(thief);
        seal.lockdown(aliceBackupPk, forged);
        assertTrue(seal.locked());

        _freeze(address(slh));
        assertFalse(seal.locked(), "a lockdown only counts while the backup verifier is trusted");
        assertTrue(seal.lockedDown());
        bytes memory again = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.prank(thief);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.lockdown(aliceBackupPk, again);

        _exec(seal, alicePk, _move(seal, 1, alice));
        assertEq(boys.ownerOf(1), alice);
    }

    /// The trade-off, stated. With one key each, the backup key wins: a thief holding Alice's backup
    /// key, while she holds only her main key, takes the Seal after RECOVERY_DELAY. (Before the box,
    /// the main key could cancel the recovery.) It is slow and loud: a week, in public, and Alice
    /// stops it at once if she still has both keys.
    function test_tradeOff_stolenBackupBeatsAMainOnlyOwner_slowly() public {
        Seal seal = _aliceSeal();
        bytes memory thiefPk = bytes("thief falcon key");
        Seal.Key memory tk = _key(address(falcon), thiefPk);
        Seal.Key memory none;
        _alarm(seal); // signed by the thief, with the stolen backup key
        seal.startRecovery(tk, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(tk, none, seal.recoveryId())));

        uint64 rid = seal.pendingRecovery().id;
        bytes memory cancelSig = _sign(address(falcon), alicePk, seal.cancelDigest(rid));
        vm.expectRevert(Seal.Locked.selector);
        seal.cancelRecoveryWithSignature(rid, alicePk, cancelSig);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.expectEmit(address(seal));
        emit Seal.LockdownEnded(); // a new main key ends the alarm
        seal.finishRecovery(thiefPk, _possession(seal, address(falcon), thiefPk), "", "");
        (, bytes32 h) = seal.main();
        assertEq(h, keccak256(thiefPk));
    }

    /// The same attack against an owner who still has both keys fails at once.
    function test_stolenBackup_ownerWithBothKeysStopsItAtOnce() public {
        Seal seal = _aliceSeal();
        bytes memory thiefPk = bytes("thief falcon key");
        Seal.Key memory tk = _key(address(falcon), thiefPk);
        Seal.Key memory none;
        _alarm(seal);
        seal.startRecovery(tk, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(tk, none, seal.recoveryId())));

        // one both-keys action: drop the recovery, lift the lockdown, replace the copied backup key
        bytes memory freshBackup = bytes("alice fresh backup");
        Seal.Call[] memory fix = new Seal.Call[](3);
        fix[0] = Seal.Call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ()));
        fix[1] = Seal.Call(address(seal), 0, abi.encodeCall(Seal.endLockdown, ()));
        fix[2] = Seal.Call(
            address(seal),
            0,
            abi.encodeCall(Seal.setBackup, (_key(address(slh), freshBackup), freshBackup, _possession(seal, address(slh), freshBackup)))
        );
        _execBoth(seal, alicePk, aliceBackupPk, fix);
        assertFalse(seal.locked());
        assertEq(seal.pendingRecovery().readyAt, 0);

        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(thiefPk, "", "", "");
        // and the stolen backup key is dead
        bytes memory stale = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(aliceBackupPk, stale);
    }

    /// Audit run 2, QB-6: a thief with the backup key can't void the owner's both-keys answer by
    /// sounding the alarm again between her signing it and it landing (each alarm used to move the
    /// epoch). The alarm sounds once; a second recovery request moves nothing she signed.
    function test_stolenBackup_secondAlarmRefused_soTheOwnersAnswerLands() public {
        Seal seal = _aliceSeal();
        bytes memory thiefPk = bytes("thief falcon key");
        Seal.Key memory tk = _key(address(falcon), thiefPk);
        Seal.Key memory none;
        _alarm(seal);
        seal.startRecovery(tk, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(tk, none, seal.recoveryId())));

        // Alice signs her answer with both keys: replace the copied backup key, lift the lockdown.
        bytes memory freshBackup = bytes("alice fresh backup");
        Seal.Call[] memory fix = new Seal.Call[](2);
        fix[0] = Seal.Call(
            address(seal),
            0,
            abi.encodeCall(Seal.setBackup, (_key(address(slh), freshBackup), freshBackup, _possession(seal, address(slh), freshBackup)))
        );
        fix[1] = Seal.Call(address(seal), 0, abi.encodeCall(Seal.endLockdown, ()));
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(fix, terms, seal.bothNonce());
        bytes memory sig = _sign(address(falcon), alicePk, d);
        bytes memory backupSig = _sign(address(slh), aliceBackupPk, d);

        // The thief sees it coming and tries to get in first.
        bytes memory again = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.expectRevert(Seal.AlreadyLocked.selector);
        seal.lockdown(aliceBackupPk, again);
        seal.startRecovery(tk, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(tk, none, seal.recoveryId())));

        vm.prank(relayer);
        seal.executeWithBoth(fix, terms, alicePk, sig, aliceBackupPk, backupSig);
        assertFalse(seal.locked());
        assertEq(seal.pendingRecovery().readyAt, 0, "replacing the backup key cancels the thief's recovery");
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(thiefPk, "", "", "");
    }

    /// Audit run 2, QB-15: one action at a time. An action's calls can't run another action of the
    /// same Seal, so an approval the inner one gave can't outlive it inside the outer one.
    function test_action_cantRunAnotherActionOfTheSameSealInsideIt() public {
        Seal seal = _aliceSeal();
        Queued memory inner = _queue(seal, alicePk, _call(address(0xBEEF), 0, ""));
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        Seal.Call[] memory outer =
            _call(address(seal), 0, abi.encodeCall(Seal.run, (inner.calls, inner.terms, inner.nonce)));
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(outer, terms, seal.bothNonce());
        bytes memory sig = _sign(address(falcon), alicePk, d);
        bytes memory backupSig = _sign(address(slh), aliceBackupPk, d);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.Busy.selector)));
        vm.prank(relayer);
        seal.executeWithBoth(outer, terms, alicePk, sig, aliceBackupPk, backupSig);
        _run(seal, inner); // on its own it runs
        assertFalse(seal.executing());
    }

    /// A personal watchtower, instead of a council: Alice pre-signs an alarm with her backup key
    /// and hands it to anyone she picks. It can only sound the alarm (it moves nothing), and it goes
    /// stale when her keys change, so she hands over a fresh one.
    function test_watchtower_preSignedAlarm() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        bytes memory preSigned = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());

        // weeks later a thief queues a move Alice didn't make; the watchtower sees it and acts
        vm.warp(vm.getBlockTimestamp() + 30 days);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, thief));
        vm.prank(makeAddr("watchtower"));
        seal.lockdown(aliceBackupPk, preSigned);
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(Seal.NoOrder.selector);
        _run(seal, q);
        assertEq(boys.ownerOf(1), address(seal));

        // the alarm is used up: the epoch moved, so the same signature can't sound it again
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.endLockdown, ())));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(aliceBackupPk, preSigned);
    }

    // ------------------------------------------------------------ no way around the box

    /// ERC-1271 signatures act at once (a permit, an off-chain order), so they need both keys.
    function test_erc1271_mainKeyAloneCantSignAroundTheBox() public {
        Seal seal = _aliceSeal();
        bytes32 hash = keccak256("permit: let the thief move everything");
        bytes32 d = seal.erc1271Digest(hash);
        bytes memory ms = _sign(address(falcon), alicePk, d);
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, ms, aliceBackupPk, ms)), bytes4(0xffffffff));
        bytes memory bs = _sign(address(slh), aliceBackupPk, d);
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, ms, aliceBackupPk, bs)), IERC1271.isValidSignature.selector);
    }

    /// An approval given by one run is dead in the next, even two runs in one transaction (the
    /// run counter, not the nonce, ties it to its action; the nonce is spent at queue time).
    function test_approvalFromOneRun_deadInTheNext() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        TokenGrabber grabber = new TokenGrabber();
        grabber.arm(boys, thief, 1);
        Queued memory q1 = _queue(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(grabber), true))));
        Queued memory q2 = _queue(seal, alicePk, _call(address(grabber), 0, "")); // the grabber tries during run 2
        vm.warp(vm.getBlockTimestamp() + 3 days);
        _run(seal, q1);
        assertFalse(boys.isApprovedForAll(address(seal), address(grabber)), "dead once its run returns");
        _run(seal, q2);
        assertFalse(grabber.grabbed(), "and dead inside the next run");
        assertEq(boys.ownerOf(1), address(seal));
    }

    function test_runAfterDeadline_refused() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, alice));
        vm.warp(q.terms.deadline + 1);
        vm.expectRevert(Seal.Expired.selector);
        _run(seal, q);
    }

    /// Fuzz: whatever the timing, an order never runs before its 3 days are up.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_neverRunsEarly(uint256 wait) public {
        wait = bound(wait, 0, 3 days + 1 hours);
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _queue(seal, alicePk, _move(seal, 1, alice));
        vm.warp(vm.getBlockTimestamp() + wait);
        if (wait < 3 days) {
            vm.expectRevert(Seal.OrderNotReady.selector);
            _run(seal, q);
            assertEq(boys.ownerOf(1), address(seal));
        } else {
            _run(seal, q);
            assertEq(boys.ownerOf(1), alice);
        }
    }

    /// Outside audit 1, OA-3: an alarm forged on a verifier since proved broken stays dead when Alice moves
    /// her backup key to a sound verifier with a main-key order. (It used to come back.)
    function test_forgedAlarm_staysDeadAfterTheBackupKeyMoves() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        MockPQVerifier slh2 = new MockPQVerifier("slh-dsa 2");
        bytes memory forged = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.prank(thief);
        seal.lockdown(aliceBackupPk, forged);
        _freeze(address(slh));
        _listAndWait(address(slh2), SLH);
        assertFalse(seal.locked());

        bytes memory newBackup = bytes("alice backup on the second verifier");
        Seal.Call[] memory move = _call(
            address(seal),
            0,
            abi.encodeCall(
                Seal.setBackup, (_key(address(slh2), newBackup), newBackup, _possession(seal, address(slh2), newBackup))
            )
        );
        Queued memory q = _queue(seal, alicePk, move);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        vm.expectEmit(address(seal));
        emit Seal.LockdownEnded();
        _run(seal, q);
        assertFalse(seal.lockedDown());
        assertFalse(seal.locked(), "the forged alarm came back");

        _exec(seal, alicePk, _move(seal, 1, alice));
        assertEq(boys.ownerOf(1), alice, "her main key works");
    }

    /// Both keys replacing a stolen backup key also end the thief's alarm, in one action.
    function test_stolenBackup_replacingItEndsItsAlarm() public {
        Seal seal = _aliceSeal();
        _alarm(seal);
        bytes memory freshBackup = bytes("alice fresh backup");
        _execBoth(
            seal,
            alicePk,
            aliceBackupPk,
            _call(
                address(seal),
                0,
                abi.encodeCall(
                    Seal.setBackup,
                    (_key(address(slh), freshBackup), freshBackup, _possession(seal, address(slh), freshBackup))
                )
            )
        );
        assertFalse(seal.locked(), "the stolen key's alarm still holds");
        // and the new backup key can sound a new one
        seal.lockdown(freshBackup, _sign(address(slh), freshBackup, seal.lockdownDigest()));
        assertTrue(seal.locked());
    }

    /// A key change with no alarm sounded says nothing about one (watchers follow LockdownEnded).
    function test_keyChangeWithoutAnAlarm_endsNone() public {
        Seal seal = _aliceSeal();
        bytes memory freshBackup = bytes("alice fresh backup");
        vm.recordLogs();
        _execBoth(
            seal,
            alicePk,
            aliceBackupPk,
            _call(
                address(seal),
                0,
                abi.encodeCall(
                    Seal.setBackup,
                    (_key(address(slh), freshBackup), freshBackup, _possession(seal, address(slh), freshBackup))
                )
            )
        );
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertGt(logs.length, 0);
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != Seal.LockdownEnded.selector, "LockdownEnded with no alarm");
        }
    }

    // ------------------------------------------------------------ the holder's wait (2026-12-07)

    function _pay(address to) internal pure returns (Seal.Call[] memory c) {
        c = new Seal.Call[](1);
        c[0] = Seal.Call(to, 0.1 ether, "");
    }

    /// The owner chose "holder picks": each Seal's orders wait what its holder chose, 3 to 30 days.
    function test_wait_theHolderChoosesIt() public {
        uint64[3] memory waits = [uint64(3 days), 7 days, 30 days];
        for (uint256 i; i < 3; ++i) {
            vm.expectEmit();
            emit Seal.OrderDelayChanged(waits[i]);
            Seal seal = _sealFor(abi.encode("main", i), abi.encode("backup", i), waits[i]);
            assertEq(seal.orderDelay(), waits[i]);
            vm.deal(address(seal), 1 ether);
            Seal.Call[] memory calls = _pay(bob);
            Seal.Terms memory terms = Seal.Terms(vm.getBlockTimestamp() + waits[i] + 1 hours, 0, address(0), 0);
            uint256 n = seal.nonce();
            bytes32 id = seal.queue(calls, terms, abi.encode("main", i), _signExec(seal, abi.encode("main", i), calls, terms));
            assertEq(seal.orders(id).readyAt, vm.getBlockTimestamp() + waits[i]);
            uint256 t0 = vm.getBlockTimestamp();
            vm.warp(t0 + waits[i] - 1);
            vm.expectRevert(Seal.OrderNotReady.selector);
            seal.run(calls, terms, n);
            vm.warp(t0 + waits[i]);
            seal.run(calls, terms, n);
            vm.warp(t0);
        }
    }

    function test_wait_outsideThreeToThirtyDaysIsRefused() public {
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        uint64[4] memory bad = [uint64(0), 3 days - 1, 30 days + 1, type(uint64).max];
        for (uint256 i; i < 4; ++i) {
            vm.expectRevert(SealFactory.BadDelay.selector);
            factory.createDigest(main, backup, bad[i]);
            vm.expectRevert(SealFactory.BadDelay.selector);
            factory.createSeal(main, alicePk, "", backup, aliceBackupPk, "", bad[i]);
        }
        factory.createDigest(main, backup, 3 days);
        factory.createDigest(main, backup, 30 days);
    }

    /// Both keys sign the wait: signatures for 30 days can't make a Seal that waits 3.
    function test_wait_bothKeysSignIt() public {
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        bytes32 d = factory.createDigest(main, backup, 30 days);
        bytes memory ms = _sign(address(falcon), alicePk, d);
        bytes memory bs = _sign(address(slh), aliceBackupPk, d);
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(main, alicePk, ms, backup, aliceBackupPk, bs, 3 days);
        // the address doesn't depend on the wait, so Boys sent there early are safe whatever is chosen
        assertEq(factory.createSeal(main, alicePk, ms, backup, aliceBackupPk, bs, 30 days), factory.sealAddress(main, backup));
    }

    /// Both keys change the wait at once; nobody else can.
    function test_wait_bothKeysChangeItAtOnce() public {
        Seal seal = _aliceSeal();
        vm.expectRevert(Seal.NotSelf.selector);
        seal.setOrderDelay(30 days);

        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.setOrderDelay, (30 days))));
        assertEq(seal.orderDelay(), 30 days);
        bytes32 id = _queue(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setOrderDelay, (3 days)))).id;
        assertEq(seal.orders(id).readyAt, vm.getBlockTimestamp() + 30 days, "the next order waits the new time");

        Seal.Call[] memory tooShort = _call(address(seal), 0, abi.encodeCall(Seal.setOrderDelay, (3 days - 1)));
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(tooShort, terms, seal.bothNonce());
        bytes memory sig = _sign(address(falcon), alicePk, d);
        bytes memory bsig = _sign(address(slh), aliceBackupPk, d);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadDelay.selector)));
        seal.executeWithBoth(tooShort, terms, alicePk, sig, aliceBackupPk, bsig);

        Seal.Call[] memory tooLong = _call(address(seal), 0, abi.encodeCall(Seal.setOrderDelay, (30 days + 1)));
        d = seal.executeWithBothDigest(tooLong, terms, seal.bothNonce());
        sig = _sign(address(falcon), alicePk, d);
        bsig = _sign(address(slh), aliceBackupPk, d);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadDelay.selector)));
        seal.executeWithBoth(tooLong, terms, alicePk, sig, aliceBackupPk, bsig);
        assertEq(seal.orderDelay(), 30 days);
    }

    /// A thief with the main key can't shorten the wait quietly: the change itself waits the
    /// current wait, in public, and the alarm kills it. Orders already waiting keep their time.
    function test_wait_shorteningWithTheMainKeyWaitsTheCurrentWait() public {
        Seal seal = _sealFor(alicePk, aliceBackupPk, 30 days);
        vm.deal(address(seal), 1 ether);
        Seal.Call[] memory shorten = _call(address(seal), 0, abi.encodeCall(Seal.setOrderDelay, (3 days)));
        Seal.Terms memory terms = Seal.Terms(vm.getBlockTimestamp() + 31 days, 0, address(0), 0);
        uint256 n0 = seal.nonce();
        seal.queue(shorten, terms, alicePk, _signExec(seal, alicePk, shorten, terms));
        Seal.Call[] memory pay = _pay(thief);
        uint256 n1 = seal.nonce();
        bytes32 payId = seal.queue(pay, terms, alicePk, _signExec(seal, alicePk, pay, terms));
        uint256 t0 = vm.getBlockTimestamp();

        vm.warp(t0 + 3 days);
        vm.expectRevert(Seal.OrderNotReady.selector);
        seal.run(shorten, terms, n0);
        vm.warp(t0 + 30 days);
        seal.run(shorten, terms, n0);
        assertEq(seal.orderDelay(), 3 days);
        assertEq(seal.orders(payId).readyAt, t0 + 30 days, "a change doesn't move orders already waiting");
        seal.run(pay, terms, n1);
        assertEq(thief.balance, 0.1 ether);
    }
}
