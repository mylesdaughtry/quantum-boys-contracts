// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";

/// Outside audit 2 (2026-12-08): the three Seal findings, each as the auditors reproduced it, plus
/// the cases the fixes must keep working. See audit/OUTSIDE-AUDIT-2-2026-12-08.md.
contract OutsideAudit2Test is Base {
    address constant BOB_PAYEE = address(0xB0B);

    function _sealWithEth() internal returns (Seal seal) {
        seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
    }

    /// Both keys sign "send 1 ETH to 0xB0B" at the current both-keys counter.
    function _signedBoth(Seal seal)
        internal
        view
        returns (Seal.Call[] memory calls, Seal.Terms memory t, bytes memory ms, bytes memory bs)
    {
        calls = _call(BOB_PAYEE, 1 ether, "");
        t = _terms(0);
        bytes32 d = seal.executeWithBothDigest(calls, t, seal.bothNonce());
        ms = _sign(address(falcon), alicePk, d);
        bs = _sign(address(slh), aliceBackupPk, d);
    }

    /// Whoever holds only the main key queues an empty order that can never run.
    function _throwawayOrder(Seal seal) internal {
        Seal.Call[] memory none = new Seal.Call[](0);
        Seal.Terms memory t0 = Seal.Terms(vm.getBlockTimestamp(), 0, address(0), 0);
        bytes memory q = _sign(address(falcon), alicePk, seal.executeDigest(none, t0, seal.nonce()));
        seal.queue(none, t0, alicePk, q);
    }

    function _key0() internal pure returns (Seal.Key memory k) {}

    /// Both keys sign `calls`; the action reverts because its one call is refused with BadKey.
    function _expectBothRefused(Seal seal, Seal.Call[] memory calls) internal {
        Seal.Terms memory t = _terms(0);
        bytes32 d = seal.executeWithBothDigest(calls, t, seal.bothNonce());
        bytes memory ms = _sign(address(falcon), alicePk, d);
        bytes memory bs = _sign(address(slh), aliceBackupPk, d);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadKey.selector)));
        seal.executeWithBoth(calls, t, alicePk, ms, aliceBackupPk, bs);
    }

    // ------------------------------------------------------------ finding 1: the nonce veto

    function test_finding1_mainKeyAloneCannotVetoBothKeys() public {
        Seal seal = _sealWithEth();
        (Seal.Call[] memory calls, Seal.Terms memory t, bytes memory ms, bytes memory bs) = _signedBoth(seal);
        _throwawayOrder(seal);
        assertEq(seal.nonce(), 1);
        seal.executeWithBoth(calls, t, alicePk, ms, aliceBackupPk, bs);
        assertEq(BOB_PAYEE.balance, 1 ether);
        assertEq(seal.bothNonce(), 1);
        assertEq(seal.nonce(), 1, "a both-keys action leaves the main-key counter alone");
    }

    /// The auditors' state: the backup key's verifier is frozen, so no alarm can sound first.
    /// Since audit run 3 (QB-24) both keys can't act at once in this state at all (the frozen
    /// backup half can be forged). The holder's way out is a main-key order that moves the backup
    /// key to a sound verifier; then both keys act, and a main-key order still can't void that.
    function test_finding1_mainKeyAloneCannotVetoBothKeysWhenBackupVerifierIsFrozen() public {
        Seal seal = _sealWithEth();
        _freeze(address(slh));
        bytes memory alarm = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.expectRevert(Seal.Untrusted.selector);
        seal.lockdown(aliceBackupPk, alarm);

        (Seal.Call[] memory calls, Seal.Terms memory t, bytes memory ms, bytes memory bs) = _signedBoth(seal);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, t, alicePk, ms, aliceBackupPk, bs);

        MockPQVerifier slh2 = new MockPQVerifier("a fixed slh-dsa verifier");
        _listAndWait(address(slh2), SLH);
        bytes memory newBackupPk = bytes("alice backup after the break");
        Seal.Key memory nb = _key(address(slh2), newBackupPk);
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (nb, newBackupPk, _possession(seal, address(slh2), newBackupPk)))));

        (calls, t,,) = _signedBoth(seal);
        bytes32 d = seal.executeWithBothDigest(calls, t, seal.bothNonce());
        ms = _sign(address(falcon), alicePk, d);
        bs = _sign(address(slh2), newBackupPk, d);
        _throwawayOrder(seal);
        seal.executeWithBoth(calls, t, alicePk, ms, newBackupPk, bs);
        assertEq(BOB_PAYEE.balance, 1 ether);
    }

    /// A both-keys action still can't be replayed: its own counter is spent.
    function test_finding1_bothKeysActionRunsOnce() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 2 ether);
        (Seal.Call[] memory calls, Seal.Terms memory t, bytes memory ms, bytes memory bs) = _signedBoth(seal);
        seal.executeWithBoth(calls, t, alicePk, ms, aliceBackupPk, bs);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.executeWithBoth(calls, t, alicePk, ms, aliceBackupPk, bs);
        assertEq(BOB_PAYEE.balance, 1 ether);
    }

    /// A main-key order and a both-keys action signed at the same counter value are different
    /// messages: neither signature works as the other.
    function test_finding1_orderAndBothKeysDigestsNeverMatch() public {
        Seal seal = _aliceSeal();
        Seal.Call[] memory calls = _call(BOB_PAYEE, 0, "");
        Seal.Terms memory t = _terms(0);
        assertTrue(seal.executeDigest(calls, t, 0) != seal.executeWithBothDigest(calls, t, 0));
    }

    // ------------------------------------------------------------ finding 2: alarm vs an older recovery

    function test_finding2_alarmCancelsARecoveryStartedBeforeIt() public {
        Seal seal = _aliceSeal();
        Seal.Key memory named = _key(address(falcon), alicePk); // the same key, as when moving verifier
        Seal.Key memory none = _key0();
        seal.startRecovery(named, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(named, none, 0)));
        vm.warp(vm.getBlockTimestamp() + 8 days);

        vm.expectEmit(address(seal));
        emit Seal.RecoveryCancelled(0);
        seal.lockdown(aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.lockdownDigest()));
        assertEq(seal.pendingRecovery().readyAt, 0);

        // the thief holding only the main key can't finish the old request and lift the alarm
        bytes memory possession = _sign(address(falcon), alicePk, seal.possessionDigest(named));
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(alicePk, possession, "", "");
        assertTrue(seal.locked());
    }

    /// The normal way out still works: alarm first, then a recovery, which ends the alarm.
    function test_finding2_recoveryAfterTheAlarmStillWorks() public {
        Seal seal = _aliceSeal();
        seal.lockdown(aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.lockdownDigest()));
        bytes memory newPk = bytes("alice's new falcon key");
        Seal.Key memory nk = _key(address(falcon), newPk);
        Seal.Key memory none = _key0();
        seal.startRecovery(nk, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nk, none, 0)));
        vm.warp(vm.getBlockTimestamp() + seal.RECOVERY_DELAY());
        seal.finishRecovery(newPk, _sign(address(falcon), newPk, seal.possessionDigest(nk)), "", "");
        assertFalse(seal.locked());
        (, bytes32 mainHash) = seal.main();
        assertEq(mainHash, keccak256(newPk));
    }

    // ------------------------------------------------------------ finding 3: two different keys

    /// The auditors' proof: a recovery naming the backup key as the new main key is refused.
    function test_finding3_recoveryCannotMakeTheBackupKeyTheMainKey() public {
        Seal seal = _aliceSeal();
        Seal.Key memory bk = _key(address(slh), aliceBackupPk);
        Seal.Key memory none = _key0();
        bytes memory request = _sign(address(slh), aliceBackupPk, seal.recoveryDigest(bk, none, 0));
        vm.expectRevert(Seal.BadKey.selector);
        seal.startRecovery(bk, none, aliceBackupPk, request);

        bytes32 h = keccak256("any hash another contract asks about");
        bytes memory s = _sign(address(slh), aliceBackupPk, seal.erc1271Digest(h));
        assertEq(seal.isValidSignature(h, abi.encode(aliceBackupPk, s, aliceBackupPk, s)), bytes4(0xffffffff));
    }

    function test_finding3_recoveryCannotNameOneKeyForBoth() public {
        Seal seal = _aliceSeal();
        bytes memory pk = bytes("one new slh-dsa key");
        Seal.Key memory k = _key(address(slh), pk);
        bytes memory request = _sign(address(slh), aliceBackupPk, seal.recoveryDigest(k, k, 0));
        vm.expectRevert(Seal.BadKey.selector);
        seal.startRecovery(k, k, aliceBackupPk, request);
    }

    /// Still allowed: promote the backup key to main while naming a new backup key.
    function test_finding3_recoveryMayPromoteTheBackupWithANewBackup() public {
        Seal seal = _aliceSeal();
        Seal.Key memory bk = _key(address(slh), aliceBackupPk);
        bytes memory newBackupPk = bytes("alice's new slh-dsa backup");
        Seal.Key memory nb = _key(address(slh), newBackupPk);
        seal.startRecovery(bk, nb, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(bk, nb, 0)));
        vm.warp(vm.getBlockTimestamp() + seal.RECOVERY_DELAY());
        seal.finishRecovery(
            aliceBackupPk,
            _sign(address(slh), aliceBackupPk, seal.possessionDigest(bk)),
            newBackupPk,
            _sign(address(slh), newBackupPk, seal.possessionDigest(nb))
        );
        (, bytes32 mainHash) = seal.main();
        (, bytes32 backupHash) = seal.backup();
        assertEq(mainHash, keccak256(aliceBackupPk));
        assertEq(backupHash, keccak256(newBackupPk));
    }

    function test_finding3_setMainRefusesTheBackupKey() public {
        Seal seal = _aliceSeal();
        Seal.Key memory bk = _key(address(slh), aliceBackupPk);
        bytes memory possession = _sign(address(slh), aliceBackupPk, seal.possessionDigest(bk));
        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.setMain, (bk, aliceBackupPk, possession)));
        _expectBothRefused(seal, calls);
    }

    function test_finding3_setBackupRefusesTheMainKey() public {
        Seal seal = _aliceSeal();
        Seal.Key memory mk = _key(address(slh), alicePk); // the main key's bytes, on the SLH-DSA verifier
        bytes memory possession = _sign(address(slh), alicePk, seal.possessionDigest(mk));
        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (mk, alicePk, possession)));
        _expectBothRefused(seal, calls);
    }
}
