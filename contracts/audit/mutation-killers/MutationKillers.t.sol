// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";

contract KBump {
    uint256 public n;

    function bump() external payable {
        ++n;
    }
}

/// Re-enters the Seal that calls it, replaying the exact execute calldata it was armed with.
contract KReenterer {
    bytes internal replay;
    uint256 public hits;
    bool public replayOk;

    function arm(bytes calldata cd) external {
        replay = cd;
    }

    function poke() external {
        ++hits;
        if (hits == 1) {
            (bool ok,) = msg.sender.call(replay);
            replayOk = ok;
        }
    }
}

contract KRejectsEth {
    function submit(Seal s, Seal.Call[] calldata c, uint256 d, uint256 fee, bytes calldata pk, bytes calldata sig)
        external
    {
        s.execute(c, d, fee, pk, sig);
    }
}

/// A Falcon "verifier" that ignores the message (a real bug class: message not hashed in).
contract KMessageIgnoring is IPQVerifier {
    MockPQVerifier immutable inner;
    bytes internal kmsg;

    constructor(MockPQVerifier i, bytes memory m) {
        inner = i;
        kmsg = m;
    }

    function verify(bytes calldata pk, bytes calldata, bytes calldata s) external view returns (bool) {
        return inner.verify(pk, kmsg, s);
    }
}

/// A verifier that checks only the first signature byte (a real bug class: partial check).
contract KSigByte0Only is IPQVerifier {
    MockPQVerifier immutable inner;

    constructor(MockPQVerifier i) {
        inner = i;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        return s.length >= 2 && s[0] == inner.sign(pk, m)[0];
    }
}

/// Mock Falcon that reverts on a malformed (wrong-length) signature, as real decoders do.
contract KStrictLength is IPQVerifier {
    MockPQVerifier immutable inner;

    constructor(MockPQVerifier i) {
        inner = i;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        require(s.length == 40, "malformed");
        return inner.verify(pk, m, s);
    }
}

/// Honest until flipped; then accepts everything (bait-and-switch proxy).
contract KSwitchable is IPQVerifier {
    MockPQVerifier immutable inner;
    bool public evil;

    constructor(MockPQVerifier i) {
        inner = i;
    }

    function flip() external {
        evil = true;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        return evil || inner.verify(pk, m, s);
    }
}

contract KRefusingCanary {
    uint256 public mask;
    bool public revertMask;

    constructor(uint256 m, bool r) {
        mask = m;
        revertMask = r;
    }

    function fallenMask() external view returns (uint256) {
        require(!revertMask, "no mask");
        return mask;
    }

    receive() external payable {
        revert("closed");
    }
}

contract KRejectAll {
    receive() external payable {
        revert("no");
    }
}

contract MutationKillers is Base {
    Seal seal;
    KBump bump;
    uint256 home;

    function setUp() public override {
        super.setUp();
        home = block.chainid; // read before any vm.chainId
        seal = _aliceSeal();
        bump = new KBump();
        vm.deal(address(seal), 1 ether);
    }

    function _bumpCalls() internal view returns (Seal.Call[] memory) {
        return _call(address(bump), 0, abi.encodeCall(KBump.bump, ()));
    }

    // ------------------------------------------------------------ execute digest

    /// kills S20 (deadline dropped from executeDigest)
    function test_kill_execute_deadlineIsSigned() public {
        Seal.Call[] memory c = _bumpCalls();
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, d, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(c, d + 365 days, 0, alicePk, sig); // relayer stretches the deadline
    }

    /// kills S16 (block.chainid dropped from executeDigest)
    function test_kill_execute_boundToChain() public {
        Seal.Call[] memory c = _bumpCalls();
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        vm.chainId(home + 1);
        bytes memory sig = _signExec(seal, alicePk, c, d, 0);
        vm.chainId(home);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(c, d, 0, alicePk, sig);
    }

    /// kills S11 (nonce bumped after the calls: re-entrant replay of the same signed batch)
    function test_kill_execute_reentrantReplayFails() public {
        KReenterer r = new KReenterer();
        Seal.Call[] memory c = _call(address(r), 0, abi.encodeCall(KReenterer.poke, ()));
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, d, 0);
        r.arm(abi.encodeCall(Seal.execute, (c, d, 0, alicePk, sig)));
        seal.execute(c, d, 0, alicePk, sig);
        assertEq(r.hits(), 1, "signed batch ran twice");
        assertFalse(r.replayOk());
        assertEq(seal.nonce(), 1);
    }

    /// kills S06 (deadline boundary): an action is valid up to and including its deadline second
    function test_kill_execute_validAtDeadline() public {
        Seal.Call[] memory c = _bumpCalls();
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, d, 0);
        vm.warp(d);
        seal.execute(c, d, 0, alicePk, sig);
        assertEq(bump.n(), 1);
    }

    /// kills S14 (FeeFailed removed): a relayer that cannot be paid must not get a free ride
    function test_kill_execute_feeMustBePaid() public {
        KRejectsEth rel = new KRejectsEth();
        Seal.Call[] memory c = _bumpCalls();
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, d, 0.01 ether);
        vm.expectRevert(Seal.FeeFailed.selector);
        rel.submit(seal, c, d, 0.01 ether, alicePk, sig);
    }

    // ------------------------------------------------------------ ERC-1271

    /// kills S27 (address(this) dropped from erc1271Digest)
    function test_kill_1271_boundToSeal() public {
        Seal twin = _sealFor(alicePk, bytes("another backup"));
        bytes32 h = keccak256("order");
        bytes memory sig = abi.encode(alicePk, falcon.sign(alicePk, abi.encodePacked(seal.erc1271Digest(h))));
        assertEq(seal.isValidSignature(h, sig), IERC1271.isValidSignature.selector);
        assertEq(twin.isValidSignature(h, sig), bytes4(0xffffffff));
    }

    /// kills S26 (block.chainid dropped from erc1271Digest)
    function test_kill_1271_boundToChain() public {
        bytes32 h = keccak256("order");
        vm.chainId(home + 1);
        bytes memory sig = abi.encode(alicePk, falcon.sign(alicePk, abi.encodePacked(seal.erc1271Digest(h))));
        vm.chainId(home);
        assertEq(seal.isValidSignature(h, sig), bytes4(0xffffffff));
    }

    // ------------------------------------------------------------ recovery

    function _recSig(Seal s, bytes32 nk) internal view returns (bytes memory) {
        return slh.sign(aliceBackupPk, abi.encodePacked(s.recoveryDigest(nk, s.recoveryNonce())));
    }

    /// kills S47 (newKeyHash dropped from recoveryDigest): a front-runner swaps in its own key
    function test_kill_recovery_newKeyIsSigned() public {
        bytes memory sig = _recSig(seal, keccak256("alice replacement"));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(keccak256("thief key"), aliceBackupPk, sig);
    }

    /// kills S44 (block.chainid dropped from recoveryDigest)
    function test_kill_recovery_boundToChain() public {
        vm.chainId(home + 1);
        bytes memory sig = _recSig(seal, keccak256("k"));
        vm.chainId(home);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(keccak256("k"), aliceBackupPk, sig);
    }

    /// kills S45 (address(this) dropped from recoveryDigest): two Seals sharing one backup key
    function test_kill_recovery_boundToSeal() public {
        Seal second = _sealFor(bytes("alice second falcon"), aliceBackupPk);
        bytes memory sig = _recSig(seal, keccak256("k"));
        vm.expectRevert(Seal.BadSignature.selector);
        second.startRecovery(keccak256("k"), aliceBackupPk, sig);
    }

    /// kills S42 / S51b (shorter recovery delay)
    function test_kill_recovery_fullSevenDays() public {
        bytes memory newPk = bytes("alice replacement");
        seal.startRecovery(keccak256(newPk), aliceBackupPk, _recSig(seal, keccak256(newPk)));
        assertEq(seal.recoveryReadyAt(), vm.getBlockTimestamp() + 7 days);
        vm.warp(vm.getBlockTimestamp() + 7 days - 1);
        bytes memory pop = _possession(seal, newPk);
        vm.expectRevert(Seal.RecoveryNotReady.selector);
        seal.finishRecovery(newPk, pop);
    }

    /// kills S36 (zero new key accepted)
    function test_kill_recovery_rejectsZeroKey() public {
        bytes memory sig = _recSig(seal, bytes32(0));
        vm.expectRevert(Seal.WrongKey.selector);
        seal.startRecovery(bytes32(0), aliceBackupPk, sig);
    }

    /// kills S52 (finishRecovery without proof of possession)
    function test_kill_recovery_finishNeedsPossession() public {
        bytes memory newPk = bytes("alice replacement");
        seal.startRecovery(keccak256(newPk), aliceBackupPk, _recSig(seal, keccak256(newPk)));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory junk = _possession(seal, bytes("some other key"));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.finishRecovery(newPk, junk);
    }

    // ------------------------------------------------------------ key management

    function _rotateFails(bytes memory newPk, bytes memory poss) internal {
        Seal.Call[] memory c = _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, poss)));
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, d, 0);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadSignature.selector))
        );
        seal.execute(c, d, 0, alicePk, sig);
    }

    /// kills S57 (keyHash dropped from possessionDigest)
    function test_kill_possession_boundToKey() public {
        bytes memory newPk = bytes("alice new falcon");
        _rotateFails(newPk, falcon.sign(newPk, abi.encodePacked(seal.possessionDigest(keccak256("other")))));
    }

    /// kills S56 (address(this) dropped from possessionDigest)
    function test_kill_possession_boundToSeal() public {
        Seal twin = _sealFor(alicePk, bytes("another backup"));
        bytes memory newPk = bytes("alice new falcon");
        _rotateFails(newPk, falcon.sign(newPk, abi.encodePacked(twin.possessionDigest(keccak256(newPk)))));
    }

    /// kills S55 (block.chainid dropped from possessionDigest)
    function test_kill_possession_boundToChain() public {
        bytes memory newPk = bytes("alice new falcon");
        vm.chainId(home + 1);
        bytes memory poss = _possession(seal, newPk);
        vm.chainId(home);
        _rotateFails(newPk, poss);
    }

    /// kills S32 and S33 (setBackup accepts a zero hash / an algorithm with no verifier)
    function test_kill_setBackup_rejectsUnusableBackups() public {
        Seal.Call[] memory c = _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (SLH, bytes32(0))));
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, d, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadBackup.selector)));
        seal.execute(c, d, 0, alicePk, sig);

        c = _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (MLDSA, keccak256("b"))));
        sig = _signExec(seal, alicePk, c, d, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadBackup.selector)));
        seal.execute(c, d, 0, alicePk, sig);

        c = _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (uint8(0), keccak256("b"))));
        sig = _signExec(seal, alicePk, c, d, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(Seal.BadBackup.selector)));
        seal.execute(c, d, 0, alicePk, sig);
    }

    // ------------------------------------------------------------ factory

    /// kills F16 (keyHash dropped from _salt): an attacker's key must not land on a victim's
    /// predicted (counterfactual) Seal address.
    function test_kill_factory_addressBindsFalconKey() public {
        bytes32 bh = keccak256("victim backup");
        address victimAddr = factory.sealAddress(keccak256("victim falcon"), SLH, bh);
        bytes memory atk = bytes("attacker falcon");
        bytes memory sig = falcon.sign(atk, abi.encodePacked(factory.createDigest(keccak256(atk), SLH, bh)));
        address made = factory.createSeal(atk, SLH, bh, sig);
        assertTrue(made != victimAddr, "attacker key took the victim's Seal address");
        assertFalse(factory.isSeal(victimAddr));
    }

    /// kills F10 (block.chainid dropped from createDigest)
    function test_kill_factory_createBoundToChain() public {
        bytes memory pk = bytes("carol falcon");
        bytes32 bh = keccak256("carol backup");
        vm.chainId(home + 1);
        bytes memory sig = falcon.sign(pk, abi.encodePacked(factory.createDigest(keccak256(pk), SLH, bh)));
        vm.chainId(home);
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(pk, SLH, bh, sig);
    }

    // ------------------------------------------------------------ registry

    Seal council;
    bytes councilPk = bytes("council falcon");

    function _gov() internal {
        council = _sealFor(councilPk, bytes("council backup"));
        registry.setGovernor(address(council));
    }

    function _empty() internal pure returns (VerifierRegistry.KnownAnswer memory k) {}

    function _propose(uint8 alg, address next, VerifierRegistry.KnownAnswer memory k) internal {
        _exec(council, councilPk, _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (alg, next, k))), 0);
    }

    function _proposeFails(uint8 alg, address next, VerifierRegistry.KnownAnswer memory k, bytes memory inner) internal {
        Seal.Call[] memory c = _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (alg, next, k)));
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(council, councilPk, c, d, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, inner));
        council.execute(c, d, 0, councilPk, sig);
    }

    /// kills R16 (shorter TIMELOCK)
    function test_kill_registry_fullThirtyDays() public {
        _gov();
        _propose(FALCON, address(new MockPQVerifier("falcon")), _empty());
        (, uint64 readyAt) = registry.pending(FALCON);
        assertEq(readyAt, vm.getBlockTimestamp() + 30 days);
        vm.warp(vm.getBlockTimestamp() + 30 days - 1);
        vm.expectRevert(VerifierRegistry.TooEarly.selector);
        registry.activate(FALCON);
    }

    /// kills R17 (a replacement proposal inherits the old proposal's clock)
    function test_kill_registry_reproposeRestartsClock() public {
        _gov();
        _propose(FALCON, address(new MockPQVerifier("falcon")), _empty());
        vm.warp(vm.getBlockTimestamp() + 29 days);
        address second = address(new MockPQVerifier("falcon"));
        _propose(FALCON, second, _empty());
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.expectRevert(VerifierRegistry.TooEarly.selector);
        registry.activate(FALCON);
    }

    /// kills R23 (activate does not re-run the known-answer test)
    function test_kill_registry_activateRechecksKat() public {
        _gov();
        KSwitchable sw = new KSwitchable(falcon);
        _propose(FALCON, address(sw), _empty());
        sw.flip(); // now accepts everything
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        registry.activate(FALCON);
    }

    /// kills R32 (the changed-message negative check dropped)
    function test_kill_registry_rejectsMessageIgnoringVerifier() public {
        _gov();
        KMessageIgnoring v = new KMessageIgnoring(falcon, bytes("known-answer message"));
        _proposeFails(FALCON, address(v), _empty(), abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
    }

    /// kills R33 (the changed-signature negative check dropped)
    function test_kill_registry_rejectsPartialSignatureCheck() public {
        _gov();
        KSigByte0Only v = new KSigByte0Only(falcon);
        // precondition: the shortcut verifier really is forgeable (accepts a 1-byte-matching junk sig)
        bytes memory real = falcon.sign(bytes("pk"), bytes("m"));
        bytes memory junk = new bytes(40);
        junk[0] = real[0];
        assertTrue(v.verify(bytes("pk"), bytes("m"), junk));
        _proposeFails(FALCON, address(v), _empty(), abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
    }

    /// kills R34 (registry treats a reverting verifier as "valid")
    function test_kill_registry_revertingVerifierFailsClosed() public {
        KStrictLength strict = new KStrictLength(falcon);
        uint8[] memory a = new uint8[](1);
        a[0] = FALCON;
        address[] memory vs = new address[](1);
        vs[0] = address(strict);
        VerifierRegistry.KnownAnswer[] memory ks = new VerifierRegistry.KnownAnswer[](1);
        ks[0] = _kat(falcon);
        VerifierRegistry r = new VerifierRegistry(a, vs, ks);
        assertFalse(r.verify(FALCON, alicePk, bytes("anything"), hex"00"), "malformed signature accepted");
    }

    /// kills R11 / R18 / R25
    function test_kill_registry_guards() public {
        _gov();
        _proposeFails(uint8(0), address(new MockPQVerifier("x")), _kat(falcon), abi.encodeWithSelector(VerifierRegistry.BadAlgorithm.selector));

        Seal.Call[] memory c = _call(address(registry), 0, abi.encodeCall(VerifierRegistry.cancel, (FALCON)));
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(council, councilPk, c, d, 0);
        vm.expectRevert(abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(VerifierRegistry.NothingPending.selector)));
        council.execute(c, d, 0, councilPk, sig);

        _propose(FALCON, address(new MockPQVerifier("falcon")), _empty());
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON);
        (address next,) = registry.pending(FALCON);
        assertEq(next, address(0));
        vm.expectRevert(VerifierRegistry.NothingPending.selector);
        registry.activate(FALCON);
    }

    // ------------------------------------------------------------ money

    function _boysWith(address canary_, address payable treasury_) internal returns (QuantumBoys b) {
        b = new QuantumBoys(factory, canary_, renderer, treasury_, mintStart);
        vm.warp(mintStart);
        vm.prank(alice);
        b.mint{value: 0.15 ether}(alice, 10);
    }

    /// kills Q13 (canary share sent to the treasury while a rung still stands)
    function test_kill_money_partlyFallenRefusingCanaryKeepsShare() public {
        QuantumBoys b = _boysWith(address(new KRefusingCanary(0x1, false)), treasury);
        b.withdraw();
        assertEq(b.canaryOwed(), 10 * b.CANARY_CUT());
        assertEq(treasury.balance, 10 * (0.015 ether - b.CANARY_CUT()));
    }

    /// kills Q21 (fallenMask failure read as "all fallen")
    function test_kill_money_unreadableMaskKeepsShare() public {
        QuantumBoys b = _boysWith(address(new KRefusingCanary(0, true)), treasury);
        b.withdraw();
        assertEq(b.canaryOwed(), 10 * b.CANARY_CUT());
    }

    /// kills Q19 (treasury payment failure swallowed)
    function test_kill_money_treasuryFailureReverts() public {
        QuantumBoys b = _boysWith(address(canary), payable(address(new KRejectAll())));
        vm.expectRevert(QuantumBoys.PayFailed.selector);
        b.withdraw();
    }

    /// kills Q22 (constructor zero-address checks)
    function test_kill_ctor_rejectsZeroAddresses() public {
        vm.expectRevert(QuantumBoys.ZeroAddress.selector);
        new QuantumBoys(factory, address(0), renderer, treasury, mintStart);
        vm.expectRevert(QuantumBoys.ZeroAddress.selector);
        new QuantumBoys(factory, address(canary), renderer, payable(address(0)), mintStart);
    }
}
