// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";

contract Counter {
    uint256 public count;

    function bump() external payable returns (uint256) {
        return ++count;
    }

    function fail() external pure {
        revert("nope");
    }
}

contract SealTest is Base {
    Seal seal;
    Counter counter;

    function setUp() public override {
        super.setUp();
        seal = _aliceSeal();
        counter = new Counter();
        vm.deal(address(seal), 1 ether);
    }

    // ------------------------------------------------------------ creation

    function test_create_addressIsPredictable() public {
        bytes memory pk = bytes("carol falcon");
        bytes memory bk = bytes("carol backup");
        address predicted = factory.sealAddress(keccak256(pk), SLH, keccak256(bk));
        assertEq(predicted.code.length, 0);
        Seal s = _sealFor(pk, bk);
        assertEq(address(s), predicted);
        assertTrue(factory.isSeal(predicted));
        assertEq(s.keyHash(), keccak256(pk));
        assertEq(s.backupAlg(), SLH);
        assertEq(s.backupKeyHash(), keccak256(bk));
    }

    function test_create_needsProofOfPossession() public {
        bytes memory pk = bytes("carol falcon");
        bytes32 bh = keccak256("carol backup");
        bytes memory sigByOther = falcon.sign(bytes("mallory"), abi.encodePacked(factory.createDigest(keccak256(pk), SLH, bh)));
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(pk, SLH, bh, sigByOther);
    }

    function test_create_rejectsBadBackup() public {
        bytes memory pk = bytes("carol falcon");
        vm.expectRevert(SealFactory.BadBackup.selector);
        factory.createSeal(pk, FALCON, keccak256("b"), ""); // backup must be another family
        vm.expectRevert(SealFactory.BadBackup.selector);
        factory.createSeal(pk, MLDSA, keccak256("b"), ""); // no ML-DSA verifier installed yet
        vm.expectRevert(SealFactory.BadBackup.selector);
        factory.createSeal(pk, SLH, bytes32(0), "");
    }

    function test_create_onlyOnce() public {
        bytes32 digest = factory.createDigest(keccak256(alicePk), SLH, keccak256(aliceBackupPk));
        bytes memory sig = falcon.sign(alicePk, abi.encodePacked(digest));
        vm.expectRevert(SealFactory.SealExists.selector);
        factory.createSeal(alicePk, SLH, keccak256(aliceBackupPk), sig);
    }

    function test_initialize_onlyFactoryOnce() public {
        vm.expectRevert(Seal.NotFactory.selector);
        seal.initialize(bytes32(uint256(5)), SLH, bytes32(uint256(6)));
        vm.prank(address(factory));
        vm.expectRevert(Seal.AlreadyInitialized.selector);
        seal.initialize(bytes32(uint256(5)), SLH, bytes32(uint256(6)));
    }

    function test_implementation_isUnusable() public {
        Seal impl = Seal(payable(factory.implementation()));
        assertEq(impl.keyHash(), bytes32(uint256(1)));
        vm.prank(address(factory));
        vm.expectRevert(Seal.AlreadyInitialized.selector);
        impl.initialize(keccak256(alicePk), SLH, keccak256(aliceBackupPk));
    }

    // ------------------------------------------------------------ execute

    function test_execute_runsCallsAndPaysRelayer() public {
        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(counter), 0.1 ether, abi.encodeCall(Counter.bump, ()));
        calls[1] = Seal.Call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        bytes[] memory out = _exec(seal, alicePk, calls, 0.01 ether);
        assertEq(abi.decode(out[1], (uint256)), 2);
        assertEq(counter.count(), 2);
        assertEq(address(counter).balance, 0.1 ether);
        assertEq(relayer.balance, 0.01 ether);
        assertEq(seal.nonce(), 1);
    }

    function test_execute_rejectsWrongKey() public {
        bytes memory otherPk = bytes("mallory falcon");
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, otherPk, calls, deadline, 0);
        vm.expectRevert(Seal.WrongKey.selector);
        seal.execute(calls, deadline, 0, otherPk, sig);
    }

    function test_execute_rejectsTamperedCalls() public {
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        calls[0].value = 0.5 ether;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, deadline, 0, alicePk, sig);
        calls[0].value = 0;
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, deadline, 1 ether, alicePk, sig); // relayer raised its own fee
    }

    function test_execute_noReplay() public {
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        seal.execute(calls, deadline, 0, alicePk, sig);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, deadline, 0, alicePk, sig);
    }

    function test_execute_signatureIsBoundToOneSeal() public {
        // Same Falcon key, different backup: a different Seal. Its signatures don't carry over.
        Seal twin = _sealFor(alicePk, bytes("another backup"));
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        twin.execute(calls, deadline, 0, alicePk, sig);
    }

    function test_execute_expires() public {
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.warp(deadline + 1);
        vm.expectRevert(Seal.Expired.selector);
        seal.execute(calls, deadline, 0, alicePk, sig);
    }

    function test_execute_failedCallRevertsEverything() public {
        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        calls[1] = Seal.Call(address(counter), 0, abi.encodeCall(Counter.fail, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 1, abi.encodeWithSignature("Error(string)", "nope"))
        );
        seal.execute(calls, deadline, 0, alicePk, sig);
        assertEq(counter.count(), 0);
        assertEq(seal.nonce(), 0);
    }

    function testFuzz_execute_randomSignatureRejected(bytes calldata junk) public {
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        vm.assume(keccak256(junk) != keccak256(_signExec(seal, alicePk, calls, deadline, 0)));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, deadline, 0, alicePk, junk);
    }

    // ------------------------------------------------------------ ERC-1271

    function test_erc1271() public view {
        bytes32 orderHash = keccak256("a marketplace order");
        bytes memory sig = falcon.sign(alicePk, abi.encodePacked(seal.erc1271Digest(orderHash)));
        assertEq(seal.isValidSignature(orderHash, abi.encode(alicePk, sig)), IERC1271.isValidSignature.selector);

        // Signed for a different order.
        assertEq(seal.isValidSignature(keccak256("other"), abi.encode(alicePk, sig)), bytes4(0xffffffff));
        // Raw hash signed without the Seal's wrapper.
        bytes memory raw = falcon.sign(alicePk, abi.encodePacked(orderHash));
        assertEq(seal.isValidSignature(orderHash, abi.encode(alicePk, raw)), bytes4(0xffffffff));
        // Someone else's key.
        bytes memory pk2 = bytes("mallory");
        bytes memory sig2 = falcon.sign(pk2, abi.encodePacked(seal.erc1271Digest(orderHash)));
        assertEq(seal.isValidSignature(orderHash, abi.encode(pk2, sig2)), bytes4(0xffffffff));
    }

    // ------------------------------------------------------------ key changes

    function test_rotateKey() public {
        bytes memory newPk = bytes("alice new falcon");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, _possession(seal, newPk)))), 0);
        assertEq(seal.keyHash(), keccak256(newPk));

        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory oldSig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(Seal.WrongKey.selector);
        seal.execute(calls, deadline, 0, alicePk, oldSig);
        _exec(seal, newPk, calls, 0);
        assertEq(counter.count(), 1);
    }

    function test_rotateKey_needsPossession() public {
        bytes memory newPk = bytes("alice new falcon");
        bytes memory wrong = _possession(seal, bytes("typo'd key"));
        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, wrong)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadSignature.selector)));
        seal.execute(calls, deadline, 0, alicePk, sig);
    }

    function test_adminFunctions_onlyThroughExecute() public {
        vm.startPrank(alice);
        vm.expectRevert(Seal.NotSelf.selector);
        seal.rotateKey(bytes("x"), "");
        vm.expectRevert(Seal.NotSelf.selector);
        seal.setBackup(SLH, bytes32(uint256(1)));
        vm.expectRevert(Seal.NotSelf.selector);
        seal.cancelRecovery();
        vm.stopPrank();
    }

    function test_setBackup() public {
        bytes32 nb = keccak256("new backup");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (SLH, nb))), 0);
        assertEq(seal.backupKeyHash(), nb);

        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (FALCON, nb)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadBackup.selector)));
        seal.execute(calls, deadline, 0, alicePk, sig);
    }

    // ------------------------------------------------------------ recovery

    function _startRecovery(bytes memory newPk) internal {
        bytes32 digest = seal.recoveryDigest(keccak256(newPk), seal.recoveryNonce());
        bytes memory sig = slh.sign(aliceBackupPk, abi.encodePacked(digest));
        seal.startRecovery(keccak256(newPk), aliceBackupPk, sig);
    }

    function test_recovery_afterDelay() public {
        bytes memory newPk = bytes("alice replacement falcon");
        _startRecovery(newPk);
        assertEq(seal.pendingKeyHash(), keccak256(newPk));

        bytes memory pop = _possession(seal, newPk);
        vm.expectRevert(Seal.RecoveryNotReady.selector);
        seal.finishRecovery(newPk, pop);

        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.prank(bob); // anyone can finish it
        seal.finishRecovery(newPk, pop);
        assertEq(seal.keyHash(), keccak256(newPk));
        assertEq(seal.pendingKeyHash(), bytes32(0));
        _exec(seal, newPk, _call(address(counter), 0, abi.encodeCall(Counter.bump, ())), 0);
    }

    function test_recovery_falconKeyCanCancel() public {
        bytes memory thiefPk = bytes("thief falcon");
        _startRecovery(thiefPk); // backup key was stolen
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ())), 0);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, thiefPk);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(thiefPk, pop);
        assertEq(seal.keyHash(), keccak256(alicePk));
    }

    function test_recovery_rotatingTheKeyAlsoCancels() public {
        _startRecovery(bytes("thief falcon"));
        bytes memory newPk = bytes("alice new falcon");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, _possession(seal, newPk)))), 0);
        assertEq(seal.pendingKeyHash(), bytes32(0));
    }

    /// Backup key stolen: replacing it kills the thief's recovery, and the old backup is useless.
    function test_recovery_replacingTheBackupCancels() public {
        _startRecovery(bytes("thief falcon"));
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (SLH, keccak256("fresh backup")))), 0);
        assertEq(seal.pendingKeyHash(), bytes32(0));
        bytes32 digest = seal.recoveryDigest(keccak256("thief again"), seal.recoveryNonce());
        bytes memory sig = slh.sign(aliceBackupPk, abi.encodePacked(digest));
        vm.expectRevert(Seal.WrongKey.selector);
        seal.startRecovery(keccak256("thief again"), aliceBackupPk, sig);
    }

    function test_recovery_rejectsWrongBackupOrReplay() public {
        bytes32 nk = keccak256("new");
        bytes32 digest = seal.recoveryDigest(nk, 0);
        bytes memory otherPk = bytes("not the backup");
        bytes memory otherSig = slh.sign(otherPk, abi.encodePacked(digest));
        vm.expectRevert(Seal.WrongKey.selector);
        seal.startRecovery(nk, otherPk, otherSig);

        // A Falcon-style signature from the right key doesn't count: it must be the backup scheme.
        bytes memory falconSig = falcon.sign(aliceBackupPk, abi.encodePacked(digest));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(nk, aliceBackupPk, falconSig);

        bytes memory sig = slh.sign(aliceBackupPk, abi.encodePacked(digest));
        seal.startRecovery(nk, aliceBackupPk, sig);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(nk, aliceBackupPk, sig); // nonce moved on
    }

    function test_recovery_finishNeedsTheAnnouncedKey() public {
        _startRecovery(bytes("announced"));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory other = bytes("swapped in later");
        bytes memory pop = _possession(seal, other);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(other, pop);
    }

    // ------------------------------------------------------------ receiving

    function test_receivesEthAndTokens() public {
        (bool ok,) = address(seal).call{value: 1 ether}("");
        assertTrue(ok);
        _mint(alice, 1);
        vm.prank(alice);
        boys.safeTransferFrom(alice, address(seal), 1);
        assertEq(boys.ownerOf(1), address(seal));
        assertTrue(seal.supportsInterface(type(IERC1271).interfaceId));
    }

    // ------------------------------------------------------------ gas

    function test_gas_report() public {
        Seal.Call[] memory calls = _call(address(counter), 0, abi.encodeCall(Counter.bump, ()));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        uint256 g = gasleft();
        seal.execute(calls, deadline, 0, alicePk, sig);
        emit log_named_uint("execute, overhead without Falcon (mock verifier)", g - gasleft());

        bytes memory pk = bytes("carol falcon");
        bytes32 bh = keccak256("carol backup");
        bytes memory pop = falcon.sign(pk, abi.encodePacked(factory.createDigest(keccak256(pk), SLH, bh)));
        g = gasleft();
        factory.createSeal(pk, SLH, bh, pop);
        emit log_named_uint("createSeal, overhead without Falcon (mock verifier)", g - gasleft());
    }
}
