// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";

contract Target {
    uint256 public value;
    address public lastCaller;

    function set(uint256 v) external payable {
        value = v;
        lastCaller = msg.sender;
    }

    function fail() external pure {
        revert("nope");
    }
}

/// Records whether the calling Seal says it is executing.
contract ExecutingProbe {
    bool public seen;

    function probe() external {
        seen = Seal(payable(msg.sender)).executing();
    }
}

/// Called by a Seal's signed action, it calls the Seal back with a stored payload (the same action
/// again) and records why that failed.
contract Replayer {
    bytes internal _payload;
    bytes public lastError;

    function store(bytes calldata payload) external {
        _payload = payload;
    }

    function go() external {
        (bool ok, bytes memory err) = msg.sender.call(_payload);
        lastError = ok ? bytes("replayed!") : err;
    }
}

/// Swallows a failing inner call: the kind of target a gas-starving relayer would exploit.
contract Swallower {
    uint256 public done;

    function heavy() external {
        (bool ok,) = address(this).call(abi.encodeCall(this.work, ()));
        if (ok) done = 1;
    }

    function work() external pure {
        uint256 x;
        for (uint256 i; i < 2000; ++i) {
            x += i;
        }
    }
}

/// Records the gas each call hands it, in order.
contract GasProbe {
    uint256[] public seen;

    receive() external payable {
        seen.push(gasleft());
    }

    fallback() external payable {
        seen.push(gasleft());
    }

    function count() external view returns (uint256) {
        return seen.length;
    }
}

contract NoOp {
    receive() external payable {}

    fallback() external payable {}
}

contract SealTest is Base {
    Target target;

    function setUp() public override {
        super.setUp();
        target = new Target();
    }

    // ------------------------------------------------------------ creation

    function test_create_atPredictedAddress() public {
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        address predicted = factory.sealAddress(main, backup);
        Seal seal = _aliceSeal();
        assertEq(address(seal), predicted);
        assertTrue(factory.isSeal(address(seal)));
        (address v, bytes32 h) = seal.main();
        assertEq(v, address(falcon));
        assertEq(h, keccak256(alicePk));
        (v, h) = seal.backup();
        assertEq(v, address(slh));
        assertEq(h, keccak256(aliceBackupPk));
        assertTrue(seal.isProtected());
    }

    function test_create_needsBothPossessionSignatures() public {
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        bytes32 d = factory.createDigest(main, backup, WAIT);
        bytes memory mainSig = _sign(address(falcon), alicePk, d);
        bytes memory backupSig = _sign(address(slh), aliceBackupPk, d);

        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(main, alicePk, mainSig, backup, aliceBackupPk, mainSig, WAIT);
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(main, alicePk, backupSig, backup, aliceBackupPk, backupSig, WAIT);
        vm.expectRevert(SealFactory.BadKey.selector);
        factory.createSeal(main, bytes("other key"), mainSig, backup, aliceBackupPk, backupSig, WAIT);
        vm.expectRevert(SealFactory.BadKey.selector);
        factory.createSeal(main, alicePk, mainSig, backup, bytes("other backup"), backupSig, WAIT);

        factory.createSeal(main, alicePk, mainSig, backup, aliceBackupPk, backupSig, WAIT);
        vm.expectRevert(SealFactory.SealExists.selector);
        factory.createSeal(main, alicePk, mainSig, backup, aliceBackupPk, backupSig, WAIT);
    }

    function test_create_refusesBadKeys_andSealAddressAgrees() public {
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        MockPQVerifier unlisted = new MockPQVerifier("unlisted");

        // backup on the Falcon verifier
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.sealAddress(main, _key(address(falcon), aliceBackupPk));
        // unlisted verifiers
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.sealAddress(_key(address(unlisted), alicePk), backup);
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.sealAddress(main, _key(address(unlisted), aliceBackupPk));
        // the same key twice, or a zero hash
        vm.expectRevert(SealFactory.BadKey.selector);
        factory.sealAddress(_key(address(falcon), alicePk), _key(address(slh), alicePk));
        vm.expectRevert(SealFactory.BadKey.selector);
        factory.sealAddress(Seal.Key(address(falcon), 0), backup);
        // createSeal refuses the same way
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.createSeal(main, alicePk, "", _key(address(falcon), aliceBackupPk), aliceBackupPk, "", WAIT);
    }

    function test_implementation_cannotBeUsed() public {
        Seal impl = Seal(payable(factory.implementation()));
        vm.expectRevert(Seal.NotFactory.selector);
        impl.initialize(_key(address(falcon), alicePk), _key(address(slh), aliceBackupPk), WAIT);
        vm.prank(address(factory));
        vm.expectRevert(Seal.AlreadyInitialized.selector);
        impl.initialize(_key(address(falcon), alicePk), _key(address(slh), aliceBackupPk), WAIT);
        assertFalse(impl.isProtected());
    }

    function test_initialize_onlyOnce() public {
        Seal seal = _aliceSeal();
        vm.prank(address(factory));
        vm.expectRevert(Seal.AlreadyInitialized.selector);
        seal.initialize(_key(address(falcon), bytes("x")), _key(address(slh), bytes("y")), WAIT);
    }

    // ------------------------------------------------------------ main-key orders (the box)

    /// Queues `calls` with the main key, waits, and expects the run to revert.
    function _runReverts(Seal seal, bytes memory pk, Seal.Call[] memory calls) internal {
        Queued memory q = _queue(seal, pk, calls);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        vm.expectRevert();
        _run(seal, q);
    }

    function test_execute_runsCallsAndPaysRelayer() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        _exec(seal, alicePk, _call(address(target), 0.1 ether, abi.encodeCall(Target.set, (42))), 0.01 ether);
        assertEq(target.value(), 42);
        assertEq(target.lastCaller(), address(seal));
        assertEq(address(target).balance, 0.1 ether);
        assertEq(relayer.balance, 0.01 ether);
        assertEq(seal.nonce(), 1);
    }

    function test_execute_rejectsWrongKeyBadSignatureAndReplay() public {
        Seal seal = _aliceSeal();
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0);
        bytes memory sig = _signExec(seal, alicePk, calls, terms);

        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, terms, bytes("someone else"), sig);
        bytes memory bad = bytes.concat(sig);
        bad[0] ^= 0x01;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, terms, alicePk, bad);

        seal.queue(calls, terms, alicePk, sig);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, terms, alicePk, sig);
    }

    function test_execute_termsAreSigned() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0.01 ether);
        bytes memory sig = _signExec(seal, alicePk, calls, terms);

        Seal.Terms memory changed = _terms(0.01 ether);
        changed.relayerFee = 0.02 ether;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, changed, alicePk, sig);
        changed = _terms(0.01 ether);
        changed.deadline += 1;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, changed, alicePk, sig);
        changed = _terms(0.01 ether);
        changed.minGas = 1;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, changed, alicePk, sig);

        // and the run must name the same terms the order was queued with
        uint256 n = seal.nonce();
        seal.queue(calls, terms, alicePk, sig);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        changed = Seal.Terms(terms.deadline, 0.02 ether, terms.relayer, terms.minGas);
        vm.expectRevert(Seal.NoOrder.selector);
        seal.run(calls, changed, n);
        seal.run(calls, terms, n);
    }

    function test_execute_expired() public {
        Seal seal = _aliceSeal();
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0);
        bytes memory sig = _signExec(seal, alicePk, calls, terms);
        uint256 n = seal.nonce();
        seal.queue(calls, terms, alicePk, sig);
        // a queued order that isn't run by its deadline is dead
        vm.warp(terms.deadline + 1);
        vm.expectRevert(Seal.Expired.selector);
        seal.run(calls, terms, n);
        // and a signature can't be queued after its deadline
        terms = _terms(0);
        sig = _signExec(seal, alicePk, calls, terms);
        vm.warp(terms.deadline + 1);
        vm.expectRevert(Seal.Expired.selector);
        seal.queue(calls, terms, alicePk, sig);
    }

    function test_execute_namedRelayerOnly() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0.01 ether);
        terms.relayer = relayer;
        bytes memory sig = _signExec(seal, alicePk, calls, terms);
        vm.prank(bob);
        vm.expectRevert(Seal.WrongRelayer.selector);
        seal.queue(calls, terms, alicePk, sig);
        vm.prank(relayer);
        seal.queue(calls, terms, alicePk, sig);
        // anyone can run it once it's ready; the relayer who queued it is the one paid
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        uint256 bobBefore = bob.balance;
        vm.prank(bob);
        seal.run(calls, terms, 0);
        assertEq(relayer.balance, 0.01 ether);
        assertEq(bob.balance, bobBefore);
    }

    function test_execute_gasFloor() public {
        Seal seal = _aliceSeal();
        Swallower s = new Swallower();
        Seal.Call[] memory calls = _call(address(s), 0, abi.encodeCall(Swallower.heavy, ()));
        Seal.Terms memory terms = _terms(0);
        terms.minGas = 500_000;
        bytes memory sig = _signExec(seal, alicePk, calls, terms);
        bytes32 id = seal.queue(calls, terms, alicePk, sig);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        vm.expectRevert(Seal.NotEnoughGas.selector);
        seal.run{gas: 300_000}(calls, terms, 0);
        assertTrue(seal.orders(id).readyAt != 0, "a starved run leaves the order waiting");
        seal.run{gas: 900_000}(calls, terms, 0);
        assertEq(s.done(), 1);
    }

    function test_execute_failedCallRevertsEverything() public {
        Seal seal = _aliceSeal();
        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(target), 0, abi.encodeCall(Target.set, (7)));
        calls[1] = Seal.Call(address(target), 0, abi.encodeCall(Target.fail, ()));
        Queued memory q = _queue(seal, alicePk, calls);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        vm.expectRevert();
        _run(seal, q);
        assertEq(target.value(), 0);
        assertTrue(seal.orders(q.id).readyAt != 0, "a failed run leaves the order waiting");
    }

    /// An order is used up before its calls run, so a call can't run it again.
    function test_run_orderSpentBeforeCalls() public {
        Seal seal = _aliceSeal();
        Replayer r = new Replayer();
        Seal.Call[] memory calls = _call(address(r), 0, abi.encodeCall(Replayer.go, ()));
        Queued memory q = _queue(seal, alicePk, calls);
        r.store(abi.encodeCall(Seal.run, (q.calls, q.terms, q.nonce)));
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        _run(seal, q);
        assertEq(r.lastError(), abi.encodeWithSelector(Seal.NoOrder.selector), "inner replay must find no order");
        assertEq(seal.runs(), 1);
    }

    /// Same for both keys: the nonce is spent before the calls run.
    function test_executeWithBoth_nonceSpentBeforeCalls() public {
        Seal seal = _aliceSeal();
        Replayer r = new Replayer();
        Seal.Call[] memory calls = _call(address(r), 0, abi.encodeCall(Replayer.go, ()));
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(calls, terms, 0);
        bytes memory ms = _sign(address(falcon), alicePk, d);
        bytes memory bs = _sign(address(slh), aliceBackupPk, d);
        r.store(abi.encodeCall(Seal.executeWithBoth, (calls, terms, alicePk, ms, aliceBackupPk, bs)));
        seal.executeWithBoth(calls, terms, alicePk, ms, aliceBackupPk, bs);
        assertEq(r.lastError(), abi.encodeWithSelector(Seal.BadSignature.selector), "inner replay must fail on the nonce");
        assertEq(seal.bothNonce(), 1);
        assertEq(seal.nonce(), 0, "a both-keys action leaves the main-key counter alone");
    }

    function test_executing_onlyDuringCalls() public {
        Seal seal = _aliceSeal();
        ExecutingProbe p = new ExecutingProbe();
        assertFalse(seal.executing());
        _exec(seal, alicePk, _call(address(p), 0, abi.encodeCall(ExecutingProbe.probe, ())));
        assertTrue(p.seen());
        assertFalse(seal.executing());
    }

    function test_selfOnlyFunctions() public {
        Seal seal = _aliceSeal();
        vm.expectRevert(Seal.NotSelf.selector);
        seal.setMain(_key(address(falcon), bytes("x")), bytes("x"), "");
        vm.expectRevert(Seal.NotSelf.selector);
        seal.setBackup(_key(address(slh), bytes("x")), bytes("x"), "");
        vm.expectRevert(Seal.NotSelf.selector);
        seal.cancelRecovery();
        vm.expectRevert(Seal.NotSelf.selector);
        seal.endLockdown();
    }

    // ------------------------------------------------------------ ERC-1271

    function _sig1271(Seal seal, bytes32 hash) internal view returns (bytes memory) {
        bytes32 d = seal.erc1271Digest(hash);
        return abi.encode(alicePk, _sign(address(falcon), alicePk, d), aliceBackupPk, _sign(address(slh), aliceBackupPk, d));
    }

    /// A signature another contract accepts acts at once, so it needs both keys: with the main key
    /// alone it would be a way around the box.
    function test_erc1271_needsBothKeys() public {
        Seal seal = _aliceSeal();
        bytes32 hash = keccak256("an order");
        bytes32 d = seal.erc1271Digest(hash);
        bytes memory ms = _sign(address(falcon), alicePk, d);
        bytes memory bs = _sign(address(slh), aliceBackupPk, d);
        bytes4 yes = IERC1271.isValidSignature.selector;
        bytes4 no = 0xffffffff;
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, ms, aliceBackupPk, bs)), yes);
        assertEq(seal.isValidSignature(keccak256("other"), abi.encode(alicePk, ms, aliceBackupPk, bs)), no);
        assertEq(seal.isValidSignature(hash, abi.encode(bytes("other key"), ms, aliceBackupPk, bs)), no);
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, ms, bytes("other key"), bs)), no);
        // one key's signature twice doesn't count as two keys
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, ms, aliceBackupPk, ms)), no);
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, bs, aliceBackupPk, bs)), no);
        // the old main-key-only form isn't accepted
        vm.expectRevert();
        seal.isValidSignature(hash, abi.encode(alicePk, ms));
        // a bare signature over the hash (no prefix, no domain) is refused
        bytes memory bare = falcon.sign(alicePk, abi.encodePacked(hash));
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, bare, aliceBackupPk, bs)), no);
        // the alarm moves the epoch, so it kills outstanding signatures too
        seal.lockdown(aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.lockdownDigest()));
        assertEq(seal.isValidSignature(hash, abi.encode(alicePk, ms, aliceBackupPk, bs)), no);
    }

    // ------------------------------------------------------------ key changes

    function test_setMain_rotatesKeyAndBumpsEpoch() public {
        Seal seal = _aliceSeal();
        bytes memory newPk = bytes("alice new falcon key");
        Seal.Key memory k = _key(address(falcon), newPk);
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setMain, (k, newPk, _possession(seal, address(falcon), newPk)))));
        (, bytes32 h) = seal.main();
        assertEq(h, keccak256(newPk));
        assertEq(seal.epoch(), 1);
        _exec(seal, newPk, _call(address(target), 0, abi.encodeCall(Target.set, (5))));
        assertEq(target.value(), 5);
    }

    function test_setMain_needsPossessionAndTrustedVerifier() public {
        Seal seal = _aliceSeal();
        bytes memory newPk = bytes("alice new falcon key");
        Seal.Key memory k = _key(address(falcon), newPk);
        bytes memory wrongPop = _possession(seal, address(falcon), bytes("typo"));
        _runReverts(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setMain, (k, newPk, wrongPop))));

        MockPQVerifier unlisted = new MockPQVerifier("unlisted");
        Seal.Key memory k2 = _key(address(unlisted), newPk);
        _runReverts(
            seal,
            alicePk,
            _call(address(seal), 0, abi.encodeCall(Seal.setMain, (k2, newPk, _possession(seal, address(unlisted), newPk))))
        );
    }

    /// Opting in to a newly listed verifier (for example a cheaper one or a precompile) is the
    /// holder's own signed action; nothing moves the Seal for them.
    function test_optInToNewVerifier_afterListing() public {
        Seal seal = _aliceSeal();
        MockPQVerifier faster = new MockPQVerifier("falcon, faster");
        Seal.Key memory k = _key(address(faster), alicePk);

        registry.list(address(faster), FALCON); // anyone can list
        assertFalse(registry.isTrusted(address(faster)), "not before the timelock");
        _runReverts(
            seal,
            alicePk,
            _call(address(seal), 0, abi.encodeCall(Seal.setMain, (k, alicePk, _possession(seal, address(faster), alicePk))))
        );

        vm.warp(vm.getBlockTimestamp() + registry.TIMELOCK());
        assertEq(_mainVerifier(seal), address(falcon), "listing alone moves nobody");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setMain, (k, alicePk, _possession(seal, address(faster), alicePk)))));
        assertEq(_mainVerifier(seal), address(faster));
        _exec(seal, alicePk, _call(address(target), 0, abi.encodeCall(Target.set, (9))));
        assertEq(target.value(), 9);
    }

    function test_setBackup_mustBeSlhAndProven() public {
        Seal seal = _aliceSeal();
        bytes memory newBackup = bytes("alice new backup");
        // on the Falcon verifier: refused
        Seal.Key memory onFalcon = _key(address(falcon), newBackup);
        _runReverts(
            seal,
            alicePk,
            _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (onFalcon, newBackup, _possession(seal, address(falcon), newBackup))))
        );
        // without a valid possession signature: refused
        Seal.Key memory k = _key(address(slh), newBackup);
        _runReverts(
            seal,
            alicePk,
            _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (k, newBackup, _possession(seal, address(slh), bytes("typo")))))
        );
        // proven: accepted
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (k, newBackup, _possession(seal, address(slh), newBackup)))));
        (, bytes32 h) = seal.backup();
        assertEq(h, keccak256(newBackup));
        assertEq(seal.epoch(), 1);
    }

    /// Old signatures and old orders don't come back when an old key does (A -> B -> A).
    function test_epoch_oldSignaturesAndOrdersStayDead() public {
        Seal seal = _aliceSeal();
        bytes32 hash = keccak256("an order");
        bytes memory old1271 = _sig1271(seal, hash);
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = Seal.Terms(vm.getBlockTimestamp() + 30 days, 0, address(0), 0);
        seal.queue(calls, terms, alicePk, _signExec(seal, alicePk, calls, terms)); // order 0, left waiting

        bytes memory b = bytes("key b");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setMain, (_key(address(falcon), b), b, _possession(seal, address(falcon), b)))));
        _recoverTo(seal, alicePk);
        (, bytes32 h) = seal.main();
        assertEq(h, keccak256(alicePk));
        assertEq(seal.isValidSignature(hash, old1271), bytes4(0xffffffff));
        assertTrue(vm.getBlockTimestamp() < terms.deadline);
        vm.expectRevert(Seal.NoOrder.selector);
        seal.run(calls, terms, 0);
        assertEq(target.value(), 0);
    }

    // ------------------------------------------------------------ recovery

    function _recoveryReq(Seal seal, bytes memory newPk, Seal.Key memory newBackup)
        internal
        view
        returns (Seal.Key memory main, bytes memory sig)
    {
        main = _key(address(falcon), newPk);
        sig = _sign(address(slh), aliceBackupPk, seal.recoveryDigest(main, newBackup, seal.recoveryId()));
    }

    function _recoverTo(Seal seal, bytes memory newPk) internal {
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, newPk, none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        vm.warp(vm.getBlockTimestamp() + seal.RECOVERY_DELAY());
        seal.finishRecovery(newPk, _possession(seal, address(falcon), newPk), "", "");
    }

    function test_recovery_fullFlow() public {
        Seal seal = _aliceSeal();
        bytes memory newPk = bytes("alice recovered key");
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, newPk, none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        assertEq(seal.pendingRecovery().readyAt, vm.getBlockTimestamp() + 7 days);

        bytes memory pop = _possession(seal, address(falcon), newPk);
        vm.warp(vm.getBlockTimestamp() + 7 days - 1);
        vm.expectRevert(Seal.RecoveryNotReady.selector);
        seal.finishRecovery(newPk, pop, "", "");
        vm.warp(vm.getBlockTimestamp() + 1);
        vm.expectRevert(Seal.BadKey.selector);
        seal.finishRecovery(bytes("other"), pop, "", "");
        seal.finishRecovery(newPk, pop, "", "");

        (, bytes32 h) = seal.main();
        assertEq(h, keccak256(newPk));
        _exec(seal, newPk, _call(address(target), 0, abi.encodeCall(Target.set, (3))));
        assertEq(target.value(), 3);
    }

    function test_recovery_canReplaceBackupToo() public {
        Seal seal = _aliceSeal();
        bytes memory newPk = bytes("alice recovered key");
        bytes memory newBackupPk = bytes("alice fresh backup");
        Seal.Key memory nb = _key(address(slh), newBackupPk);
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, newPk, nb);
        seal.startRecovery(main, nb, aliceBackupPk, sig);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, address(falcon), newPk);
        vm.expectRevert(Seal.BadKey.selector);
        seal.finishRecovery(newPk, pop, "", "");
        seal.finishRecovery(newPk, pop, newBackupPk, _possession(seal, address(slh), newBackupPk));
        (, bytes32 h) = seal.backup();
        assertEq(h, keccak256(newBackupPk));
    }

    function test_recovery_rejectsWrongBackupAndReplay() public {
        Seal seal = _aliceSeal();
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, bytes("k"), none);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(main, none, bytes("not the backup"), sig);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        // the signature names the new key
        (, bytes memory sig2) = _recoveryReq(seal, bytes("k"), none);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(_key(address(falcon), bytes("thief")), none, aliceBackupPk, sig2);
    }

    function test_recovery_mainKeyCancels() public {
        Seal seal = _aliceSeal();
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, bytes("thief"), none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ())));
        assertEq(seal.pendingRecovery().readyAt, 0);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(bytes("thief"), "", "", "");
    }

    /// A watchtower holds a cancel signed in advance. It doesn't use the execute nonce, so other
    /// actions in between don't kill it.
    function test_recovery_watchtowerCancel() public {
        Seal seal = _aliceSeal();
        uint64 nextId = seal.recoveryId();
        bytes memory cancel = _sign(address(falcon), alicePk, seal.cancelDigest(nextId));
        _exec(seal, alicePk, _call(address(target), 0, abi.encodeCall(Target.set, (1)))); // unrelated action

        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, bytes("thief"), none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.cancelRecoveryWithSignature(nextId + 1, alicePk, cancel);
        vm.prank(makeAddr("watchtower"));
        seal.cancelRecoveryWithSignature(nextId, alicePk, cancel);
        assertEq(seal.pendingRecovery().readyAt, 0);
    }

    function test_recovery_newRequestRestartsClock() public {
        Seal seal = _aliceSeal();
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, bytes("first"), none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        vm.warp(vm.getBlockTimestamp() + 6 days);
        (main, sig) = _recoveryReq(seal, bytes("second"), none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        assertEq(seal.pendingRecovery().readyAt, vm.getBlockTimestamp() + 7 days);
        assertEq(seal.pendingRecovery().newMain.keyHash, keccak256("second"));
    }

    function test_keyChangeCancelsRecovery() public {
        Seal seal = _aliceSeal();
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory sig) = _recoveryReq(seal, bytes("thief"), none);
        seal.startRecovery(main, none, aliceBackupPk, sig);
        bytes memory nb = bytes("fresh backup");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (_key(address(slh), nb), nb, _possession(seal, address(slh), nb)))));
        assertEq(seal.pendingRecovery().readyAt, 0);
        // the old backup key is dead
        (main, sig) = _recoveryReq(seal, bytes("thief"), none);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(main, none, aliceBackupPk, sig);
    }

    // ------------------------------------------------------------ freezes and the ways out

    function test_frozenMainVerifier_mainKeyStops() public {
        Seal seal = _aliceSeal();
        bytes32 hash = keccak256("an order");
        bytes memory sig1271 = _sig1271(seal, hash);
        _freeze(address(falcon));

        assertFalse(seal.isProtected());
        // nor do both keys sign for other contracts: anyone can forge the Falcon half now, so the
        // backup key alone would count as both (same rule as executeWithBoth; audit run 3, QB-24)
        assertEq(seal.isValidSignature(hash, sig1271), bytes4(0xffffffff));
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0);
        bytes memory sig = _signExec(seal, alicePk, calls, terms);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.queue(calls, terms, alicePk, sig);
        // and it can't cancel a recovery any more (a forger mustn't be able to block the escape)
        uint64 id = seal.recoveryId();
        bytes memory cancel = _sign(address(falcon), alicePk, seal.cancelDigest(id));
        Seal.Key memory none;
        (Seal.Key memory main, bytes memory rsig) = _recoveryReq(seal, bytes("k"), none);
        // recovery onto a frozen verifier is refused...
        vm.expectRevert(Seal.BadKey.selector);
        seal.startRecovery(main, none, aliceBackupPk, rsig);
        // ...so recover onto another trusted verifier
        MockPQVerifier other = new MockPQVerifier("a fixed falcon verifier");
        _listAndWait(address(other), FALCON);
        bytes memory newPk = bytes("alice post-break key");
        Seal.Key memory nm = _key(address(other), newPk);
        rsig = _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, id));
        seal.startRecovery(nm, none, aliceBackupPk, rsig);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.cancelRecoveryWithSignature(id, alicePk, cancel);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(newPk, _possession(seal, address(other), newPk), "", "");
        assertTrue(seal.isProtected());
        _exec(seal, newPk, _call(address(target), 0, abi.encodeCall(Target.set, (11))));
        assertEq(target.value(), 11);
    }

    /// Even if every verifier is frozen, a holder with both keys (on two different
    /// algorithms, the normal setup) still gets out.
    function test_executeWithBoth_worksWhateverTheRegistrySays() public {
        Seal seal = _aliceSeal();
        _freeze(address(falcon));
        _freeze(address(slh));
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(target), 0, abi.encodeCall(Target.set, (77))));
        assertEq(target.value(), 77);
        assertEq(seal.bothNonce(), 1);
    }

    function test_executeWithBoth_needsBothSignatures() public {
        Seal seal = _aliceSeal();
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(calls, terms, 0);
        bytes memory sig = _sign(address(falcon), alicePk, d);
        bytes memory backupSig = _sign(address(slh), aliceBackupPk, d);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.executeWithBoth(calls, terms, alicePk, sig, aliceBackupPk, sig);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.executeWithBoth(calls, terms, alicePk, backupSig, aliceBackupPk, backupSig);
        // a single-key execute signature doesn't work here, nor the reverse
        bytes memory single = _signExec(seal, alicePk, calls, terms);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.executeWithBoth(calls, terms, alicePk, single, aliceBackupPk, backupSig);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, terms, alicePk, sig);
        seal.executeWithBoth(calls, terms, alicePk, sig, aliceBackupPk, backupSig);
    }

    /// A broken main verifier that accepts anything is harmless once frozen: the main key alone
    /// can't act, and neither can "both keys", even with the real backup signature, because the
    /// frozen half is forgeable (audit run 3, QB-24).
    function test_brokenMainVerifier_frozen_isHarmless() public {
        // "falcon accepts everything": a Seal that opted in to an always-true main verifier
        address broken = address(new BrokenFalcon());
        _listAndWait(broken, FALCON);
        Seal seal = _aliceSeal();
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.setMain, (_key(broken, alicePk), alicePk, hex"00"))));
        assertEq(_mainVerifier(seal), broken);

        _freeze(broken);
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.queue(calls, terms, alicePk, hex"00");
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, terms, alicePk, hex"00", aliceBackupPk, hex"00");
        bytes memory realBackup = _sign(address(slh), aliceBackupPk, seal.executeWithBothDigest(calls, terms, seal.bothNonce()));
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, terms, alicePk, hex"00", aliceBackupPk, realBackup);
    }

    /// Every signed message names the chain and the Seal, so nothing can be replayed elsewhere.
    function test_signedMessagesAreBoundToChainAndSeal() public {
        Seal a = _aliceSeal();
        Seal b = _sealFor(bytes("bob falcon"), bytes("bob backup"));
        Seal.Call[] memory calls = _call(address(target), 0, abi.encodeCall(Target.set, (1)));
        Seal.Terms memory terms = _terms(0);
        Seal.Key memory k = _key(address(falcon), bytes("k"));
        Seal.Key memory none;
        bytes32[7] memory onA = [
            a.executeDigest(calls, terms, 0),
            a.executeWithBothDigest(calls, terms, 0),
            a.erc1271Digest(bytes32(0)),
            a.recoveryDigest(k, none, 0),
            a.possessionDigest(k),
            a.cancelOrderDigest(bytes32(0)),
            a.lockdownDigest()
        ];
        bytes32[7] memory onB = [
            b.executeDigest(calls, terms, 0),
            b.executeWithBothDigest(calls, terms, 0),
            b.erc1271Digest(bytes32(0)),
            b.recoveryDigest(k, none, 0),
            b.possessionDigest(k),
            b.cancelOrderDigest(bytes32(0)),
            b.lockdownDigest()
        ];
        vm.chainId(10);
        bytes32[7] memory otherChain = [
            a.executeDigest(calls, terms, 0),
            a.executeWithBothDigest(calls, terms, 0),
            a.erc1271Digest(bytes32(0)),
            a.recoveryDigest(k, none, 0),
            a.possessionDigest(k),
            a.cancelOrderDigest(bytes32(0)),
            a.lockdownDigest()
        ];
        for (uint256 i; i < 7; ++i) {
            assertTrue(onA[i] != onB[i], "same digest on two Seals");
            assertTrue(onA[i] != otherChain[i], "same digest on two chains");
            for (uint256 j; j < i; ++j) {
                assertTrue(onA[i] != onA[j], "two purposes share a digest");
            }
        }
        assertTrue(a.cancelDigest(0) != b.cancelDigest(0));
    }

    // ------------------------------------------------------------ receiving

    function test_receivesEthAndTokens() public {
        Seal seal = _aliceSeal();
        (bool ok,) = address(seal).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(seal.onERC721Received(address(0), address(0), 1, ""), IERC721Receiver.onERC721Received.selector);
        assertTrue(seal.supportsInterface(type(IERC1271).interfaceId));
        assertTrue(seal.supportsInterface(type(IERC721Receiver).interfaceId));
        assertFalse(seal.supportsInterface(0xdeadbeef));
    }

    // ------------------------------------------------------------ gas floor (outside audit 1, OA-2)

    /// The lowest gas `target.call(data)` succeeds with (bisection; state is put back each try).
    function _lowestGas(address to, bytes memory data) internal returns (uint256 lo) {
        lo = 30_000;
        uint256 hi = 15_000_000;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            uint256 snap = vm.snapshotState();
            (bool ok,) = to.call{gas: mid}(data);
            vm.revertToState(snap);
            if (ok) hi = mid;
            else lo = mid + 1;
        }
    }

    /// OA-2: the owner signs "each call gets at least minGas". Anyone may run an order, at
    /// any gas limit; at the lowest one `run` accepts, the call still starts with minGas.
    function test_gasFloor_run_theCallGetsMinGasAtTheLowestLimit() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        GasProbe probe = new GasProbe();
        Seal.Call[] memory calls = _call(address(probe), 1 wei, "");
        Seal.Terms memory terms = _terms(0);
        terms.minGas = 200_000;
        uint256 n = seal.nonce();
        seal.queue(calls, terms, alicePk, _signExec(seal, alicePk, calls, terms));
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());

        bytes memory runCall = abi.encodeCall(Seal.run, (calls, terms, n));
        uint256 lo = _lowestGas(address(seal), runCall);
        vm.prank(bob);
        (bool ran,) = address(seal).call{gas: lo}(runCall);
        assertTrue(ran);
        assertGe(probe.seen(0), terms.minGas, "the call got less than minGas");
    }

    /// The same through executeWithBoth, for a call carrying value and 100,000 bytes of data (the
    /// copy of the data is paid before the check), for every call of a several-call action, and
    /// for a floor high enough that the 1/64 the CALL keeps back matters.
    function test_gasFloor_bothKeys_bigDataAndEveryCall() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        GasProbe probe = new GasProbe();
        Seal.Call[] memory calls = new Seal.Call[](3);
        // The last call is the one the lowest gas limit is tight for, so the big copy goes there.
        calls[0] = Seal.Call(address(probe), 0, hex"01");
        calls[1] = Seal.Call(address(probe), 1 wei, "");
        calls[2] = Seal.Call(address(probe), 1 wei, new bytes(100_000));
        Seal.Terms memory terms = _terms(0);
        terms.minGas = 3_000_000;
        bytes32 d = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory both = abi.encodeCall(
            Seal.executeWithBoth,
            (calls, terms, alicePk, _sign(address(falcon), alicePk, d), aliceBackupPk, _sign(address(slh), aliceBackupPk, d))
        );

        uint256 lo = _lowestGas(address(seal), both);
        (bool ran,) = address(seal).call{gas: lo}(both);
        assertTrue(ran);
        assertEq(probe.count(), 3);
        for (uint256 i; i < 3; ++i) {
            assertGe(probe.seen(i), terms.minGas, "a call got less than minGas");
        }
    }

    /// A floor of zero (the wallet's default) asks for nothing: the relayer needn't leave room for
    /// it. A floor of one already asks for room for a whole CALL first.
    function test_gasFloor_zeroAsksForNothingExtra() public {
        Seal seal = _aliceSeal();
        NoOp noop = new NoOp();
        uint256 withoutFloor = _lowestBoth(seal, address(noop), 0);
        uint256 withFloor = _lowestBoth(seal, address(noop), 1);
        assertGt(withFloor, withoutFloor + 30_000);
    }

    function _lowestBoth(Seal seal, address to, uint256 minGas) internal returns (uint256) {
        Seal.Call[] memory calls = _call(to, 0, "");
        Seal.Terms memory terms = _terms(0);
        terms.minGas = minGas;
        bytes32 d = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory both = abi.encodeCall(
            Seal.executeWithBoth,
            (calls, terms, alicePk, _sign(address(falcon), alicePk, d), aliceBackupPk, _sign(address(slh), aliceBackupPk, d))
        );
        return _lowestGas(address(seal), both);
    }
}

contract BrokenFalcon {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}
