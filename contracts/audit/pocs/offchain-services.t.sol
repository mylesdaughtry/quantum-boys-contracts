// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Vm} from "forge-std/Vm.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";

/// Silent target: changes state, emits nothing.
contract Silent {
    uint256 public x;

    function poke(uint256 v) external payable {
        x = v;
    }
}

/// Experiments for the off-chain services lens (relayer, watchtower, indexer, front-end).
contract OffchainServicesTest is Base {
    bytes32 constant T_EXECUTED = keccak256("Executed(uint256,address,uint256)");
    bytes32 constant T_KEYROTATED = keccak256("KeyRotated(bytes32,bytes32)");
    bytes32 constant T_BACKUP = keccak256("BackupChanged(uint8,bytes32)");
    bytes32 constant T_RSTART = keccak256("RecoveryStarted(bytes32,uint256)");
    bytes32 constant T_RCANCEL = keccak256("RecoveryCancelled()");
    bytes32 constant T_SEALED = keccak256("Sealed(uint256,address)");
    bytes32 constant T_MDU = keccak256("MetadataUpdate(uint256)");
    bytes32 constant T_BMDU = keccak256("BatchMetadataUpdate(uint256,uint256)");

    address attacker = makeAddr("attacker");
    Seal seal;

    function setUp() public override {
        super.setUp();
        seal = _aliceSeal();
        _mint(address(seal), 1); // Boy #1 sealed in Alice's Seal
        vm.deal(address(seal), 1 ether);
    }

    function _count(Vm.Log[] memory logs, address emitter, bytes32 t0) internal pure returns (uint256 n) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == emitter && logs[i].topics.length > 0 && logs[i].topics[0] == t0) ++n;
        }
    }

    function _startRecoveryBy(Seal s, bytes memory backupPk, bytes32 newKeyHash) internal {
        bytes32 d = s.recoveryDigest(newKeyHash, s.recoveryNonce());
        bytes memory sig = slh.sign(backupPk, abi.encodePacked(d));
        s.startRecovery(newKeyHash, backupPk, sig);
    }

    // =====================================================================================
    // 1. Recovery cancel depends on someone submitting it in time.
    // =====================================================================================

    /// Backup key stolen. Alice signs a cancel and hands it to the (only) project relayer, which
    /// is down / censoring. 7 days later the thief finishes and takes the sealed Boy. The signed
    /// cancel is then dead. The same cancel self-submitted by any EOA before readyAt would have won.
    function test_relayerOutage_backupThiefWins() public {
        bytes memory thiefPk = bytes("thief falcon");
        uint256 snap = vm.snapshotState();

        _startRecoveryBy(seal, aliceBackupPk, keccak256(thiefPk));

        // Alice's wallet signs a cancel and gives it to the relayer, which never submits it.
        Seal.Call[] memory cancel = _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ()));
        uint256 deadline = vm.getBlockTimestamp() + 30 days;
        bytes memory cancelSig = _signExec(seal, alicePk, cancel, deadline, 0);

        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, thiefPk);
        seal.finishRecovery(thiefPk, pop);
        _exec(seal, thiefPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), attacker, 1))), 0);
        assertEq(boys.ownerOf(1), attacker);

        vm.expectRevert(Seal.WrongKey.selector);
        seal.execute(cancel, deadline, 0, alicePk, cancelSig);

        // Control: same cancel, self-submitted by any EOA before readyAt.
        vm.revertToState(snap);
        _startRecoveryBy(seal, aliceBackupPk, keccak256(thiefPk));
        cancelSig = _signExec(seal, alicePk, cancel, deadline, 0);
        vm.prank(makeAddr("any eoa with gas"));
        seal.execute(cancel, deadline, 0, alicePk, cancelSig);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        pop = _possession(seal, thiefPk);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(thiefPk, pop);
    }

    /// From readyAt on, cancel and finish are both valid: whoever is ordered first wins. A late
    /// cancel broadcast publicly is front-run by finishRecovery.
    function test_lateCancel_losesRaceAtReadyAt() public {
        bytes memory thiefPk = bytes("thief falcon");
        _startRecoveryBy(seal, aliceBackupPk, keccak256(thiefPk));
        uint256 readyAt = seal.recoveryReadyAt();

        Seal.Call[] memory cancel = _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ()));
        uint256 deadline = readyAt + 1 hours;

        // Window check: if nobody finishes, a cancel still works days after readyAt.
        uint256 snap = vm.snapshotState();
        vm.warp(readyAt + 3 days);
        bytes memory lateSig = _signExec(seal, alicePk, cancel, readyAt + 4 days, 0);
        seal.execute(cancel, readyAt + 4 days, 0, alicePk, lateSig);
        assertEq(seal.pendingKeyHash(), bytes32(0));
        vm.revertToState(snap);

        vm.warp(readyAt);
        bytes memory cancelSig = _signExec(seal, alicePk, cancel, deadline, 0);
        // Thief sees Alice's cancel in the public mempool and is ordered first.
        bytes memory pop = _possession(seal, thiefPk);
        seal.finishRecovery(thiefPk, pop);
        vm.expectRevert(Seal.WrongKey.selector);
        seal.execute(cancel, deadline, 0, alicePk, cancelSig);
    }

    // =====================================================================================
    // 2. Event coverage for a log-based watchtower.
    // =====================================================================================

    /// An execute that drains the Seal's ETH and pokes a silent contract leaves exactly one log:
    /// Executed(nonce, relayer, fee). No target, value, selector or call hash.
    function test_executedEvent_hidesWhatWasDone() public {
        Silent silent = new Silent();
        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(attacker, 1 ether, "");
        calls[1] = Seal.Call(address(silent), 0, abi.encodeCall(Silent.poke, (42)));
        vm.recordLogs();
        _exec(seal, alicePk, calls, 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "only one log");
        assertEq(logs[0].emitter, address(seal));
        assertEq(logs[0].topics[0], T_EXECUTED);
        assertEq(logs[0].data, abi.encode(uint256(0))); // fee only
        assertEq(attacker.balance, 1 ether);
        assertEq(address(seal).balance, 0);
    }

    /// rotateKey / setBackup clear a pending recovery but emit no RecoveryCancelled; and
    /// startRecovery can run again while one is pending, replacing the key and resetting the clock.
    function test_recoveryEvents_incompleteForEventStateMachines() public {
        vm.recordLogs();
        _startRecoveryBy(seal, aliceBackupPk, keccak256("thief key 1"));
        uint256 ready1 = seal.recoveryReadyAt();

        // Alice answers with rotateKey (not setBackup). Recovery cleared, but no RecoveryCancelled.
        bytes memory newPk = bytes("alice falcon 2");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, _possession(seal, newPk)))), 0);
        assertEq(seal.pendingKeyHash(), bytes32(0));

        // The backup key still works for the thief: a second recovery starts.
        vm.warp(vm.getBlockTimestamp() + 2 days);
        _startRecoveryBy(seal, aliceBackupPk, keccak256("thief key 2"));
        uint256 ready2 = seal.recoveryReadyAt();

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(_count(logs, address(seal), T_RSTART), 2);
        assertEq(_count(logs, address(seal), T_KEYROTATED), 1);
        assertEq(_count(logs, address(seal), T_RCANCEL), 0, "no RecoveryCancelled ever emitted");
        assertGt(ready2, ready1);

        // Restart while pending: overwrites the pending key and pushes the clock out.
        vm.warp(vm.getBlockTimestamp() + 6 days);
        _startRecoveryBy(seal, aliceBackupPk, keccak256("thief key 3"));
        assertEq(seal.pendingKeyHash(), keccak256("thief key 3"));
        assertEq(seal.recoveryReadyAt(), vm.getBlockTimestamp() + 7 days);

        // setBackup also clears silently.
        vm.recordLogs();
        _exec(seal, newPk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (SLH, keccak256("fresh")))), 0);
        logs = vm.getRecordedLogs();
        assertEq(seal.pendingKeyHash(), bytes32(0));
        assertEq(_count(logs, address(seal), T_BACKUP), 1);
        assertEq(_count(logs, address(seal), T_RCANCEL), 0);
    }

    // =====================================================================================
    // 3. Front-end: hijacked mint page and look-alike Seals.
    // =====================================================================================

    /// A cloned/hijacked page builds mint(attackerSeal, 3). The transaction goes to the genuine
    /// contract; Alice pays; the attacker's real Seal gets 3 Boys that light up as "Sealed".
    function test_hijackedMintPage_mintsVictimsBoysToAttackerSeal() public {
        Seal evil = _sealFor(bytes("attacker falcon"), bytes("attacker backup"));
        uint256 aliceBefore = alice.balance;
        uint256 cost = 3 * boys.PRICE();
        vm.recordLogs();
        vm.prank(alice);
        boys.mint{value: cost}(address(evil), 3);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(aliceBefore - alice.balance, 0.045 ether);
        assertEq(boys.balanceOf(alice), 0);
        assertEq(boys.balanceOf(address(evil)), 3);
        assertTrue(boys.isSealed(2) && boys.isSealed(3) && boys.isSealed(4));
        assertEq(_count(logs, address(boys), T_SEALED), 3);
    }

    /// The Seal address takes a free 32-byte input (backupKeyHash, never proven), so an attacker
    /// with ONE Falcon key grinds look-alike Seal addresses at keccak speed. The look-alike is a
    /// real Seal: isSeal true, Sealed event, coloured art. Only keyHash() tells them apart.
    function test_vanitySealAddress_grindsWithFreeBackupHash() public {
        address victimSeal = address(seal);
        bytes memory evilPk = bytes("attacker falcon");
        bytes32 kh = keccak256(evilPk);
        bytes32 initHash = keccak256(
            abi.encodePacked(
                hex"3d602d80600a3d3981f3363d3d373d3d3d363d73",
                factory.implementation(),
                hex"5af43d82803e903d91602b57fd5bf3"
            )
        );
        uint160 v = uint160(victimSeal);
        // Match first 2 hex chars and last 3 hex chars (20 bits) of the victim's Seal.
        uint160 headMask = uint160(0xff) << 152;
        uint160 tailMask = 0xfff;
        bytes32 bk;
        address found;
        uint256 tries;
        address fac = address(factory);
        uint8 alg = SLH;
        assembly {
            let buf := mload(0x40) // 0x00..0x5f: salt preimage; 0x60..0xb4: create2 preimage
            mstore(buf, kh)
            mstore(add(buf, 0x20), alg)
            mstore8(add(buf, 0x60), 0xff)
            mstore(add(buf, 0x61), shl(96, fac))
            mstore(add(buf, 0x95), initHash)
            for { let i := 1 } lt(i, 8000000) { i := add(i, 1) } {
                mstore(add(buf, 0x40), i)
                mstore(add(buf, 0x75), keccak256(buf, 0x60))
                let a := and(keccak256(add(buf, 0x60), 0x55), 0xffffffffffffffffffffffffffffffffffffffff)
                if and(eq(and(a, headMask), and(v, headMask)), eq(and(a, tailMask), and(v, tailMask))) {
                    bk := i
                    found := a
                    tries := i
                    break
                }
            }
        }
        assertTrue(found != address(0), "not found");
        emit log_named_uint("tries for 20 bits", tries);
        emit log_named_address("victim seal   ", victimSeal);
        emit log_named_address("look-alike    ", found);
        assertEq(factory.sealAddress(kh, SLH, bk), found);

        // Attacker creates the look-alike (one Falcon possession signature) ...
        bytes memory pop = falcon.sign(evilPk, abi.encodePacked(factory.createDigest(kh, SLH, bk)));
        address created = factory.createSeal(evilPk, SLH, bk, pop);
        assertEq(created, found);

        // ... and a fake "Seal" button sends Alice's EOA-held Boy there. Every check a UI or
        // marketplace shows passes; only keyHash() differs.
        _mint(alice, 1); // Boy #2 in Alice's EOA
        vm.prank(alice);
        boys.safeTransferFrom(alice, found, 2);
        assertTrue(boys.isSealed(2));
        assertTrue(factory.isSeal(found));
        assertTrue(Seal(payable(found)).keyHash() != keccak256(alicePk)); // the only real check
    }

    // =====================================================================================
    // 4. Signer sees only 32 bytes.
    // =====================================================================================

    function _independentDigest(address s, Seal.Call[] memory calls, uint256 deadline, uint256 fee, uint256 n)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("QB-SEAL-v1:execute"), block.chainid, s, n, keccak256(abi.encode(calls)), deadline, fee
            )
        );
    }

    /// The page shows "unseal Boy #1 to your wallet" but asks the signer to sign the digest of
    /// "send Boy #1 and all ETH to the attacker". A blind signer (signs the 32 bytes it is given)
    /// authorizes it. A signer that recomputes the digest from the calls it DISPLAYS refuses.
    function test_blindDigestSigner_vsIndependentRecompute() public {
        Seal.Call[] memory shown = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1)));
        Seal.Call[] memory actual = new Seal.Call[](2);
        actual[0] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), attacker, 1)));
        actual[1] = Seal.Call(attacker, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        uint256 n = seal.nonce();

        bytes32 asked = seal.executeDigest(actual, deadline, 0, n); // what the page sends to the signer
        assertTrue(asked != _independentDigest(address(seal), shown, deadline, 0, n)); // independent check catches it
        assertEq(_independentDigest(address(seal), actual, deadline, 0, n), asked); // formula is reproducible

        bytes memory sig = falcon.sign(alicePk, abi.encodePacked(asked)); // blind signer
        seal.execute(actual, deadline, 0, alicePk, sig);
        assertEq(boys.ownerOf(1), attacker);
        assertEq(attacker.balance, 1 ether);
    }

    /// Hijacked "create your Seal" page: uses the user's real Falcon key but the ATTACKER's backup
    /// hash. The user's signer signs createDigest (32 opaque bytes). The Seal is real, its address
    /// is what the page showed, the Boy turns Sealed. Later the attacker's backup takes it over in 7
    /// days; only a watchtower comparing backupKeyHash() / RecoveryStarted to the user's own key
    /// tool would notice.
    function test_hijackedCreatePage_plantsAttackerBackup() public {
        bytes memory carolPk = bytes("carol falcon");
        bytes memory carolBackup = bytes("carol backup (offline)");
        bytes memory evilBackup = bytes("attacker backup");
        bytes32 kh = keccak256(carolPk);

        address shown = factory.sealAddress(kh, SLH, keccak256(evilBackup)); // page shows this as "your Seal"
        bytes32 asked = factory.createDigest(kh, SLH, keccak256(evilBackup)); // page asks the signer to sign this
        bytes memory pop = falcon.sign(carolPk, abi.encodePacked(asked)); // blind signer
        Seal s = Seal(payable(factory.createSeal(carolPk, SLH, keccak256(evilBackup), pop)));
        assertEq(address(s), shown);
        assertTrue(address(s) != factory.sealAddress(kh, SLH, keccak256(carolBackup))); // the honest address

        _mint(address(s), 1);
        uint256 id = boys.totalMinted();
        assertTrue(boys.isSealed(id));
        assertTrue(s.backupKeyHash() != keccak256(carolBackup)); // the check that catches it

        bytes memory thiefPk = bytes("thief falcon");
        _startRecoveryBy(s, evilBackup, keccak256(thiefPk));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory tpop = falcon.sign(thiefPk, abi.encodePacked(s.possessionDigest(keccak256(thiefPk))));
        s.finishRecovery(thiefPk, tpop);
        _exec(s, thiefPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(s), attacker, id))), 0);
        assertEq(boys.ownerOf(id), attacker);
    }

    // =====================================================================================
    // 5. Indexer / marketplace display.
    // =====================================================================================

    /// rotateKey and finishRecovery change the art (crystals come from keyHash) with no
    /// MetadataUpdate; a canary rung falling changes every Boy with no event from the Boys.
    function test_metadataChangesWithoutEvents() public {
        string memory before = boys.tokenURI(1);
        bytes memory newPk = bytes("alice falcon 2");
        vm.recordLogs();
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, _possession(seal, newPk)))), 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(keccak256(bytes(before)) != keccak256(bytes(boys.tokenURI(1))));
        assertEq(_count(logs, address(boys), T_MDU) + _count(logs, address(boys), T_BMDU), 0);

        // recovery path
        string memory mid = boys.tokenURI(1);
        bytes memory recPk = bytes("recovered falcon");
        _startRecoveryBy(seal, aliceBackupPk, keccak256(recPk));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, recPk);
        vm.recordLogs();
        seal.finishRecovery(recPk, pop);
        logs = vm.getRecordedLogs();
        assertTrue(keccak256(bytes(mid)) != keccak256(bytes(boys.tokenURI(1))));
        assertEq(_count(logs, address(boys), T_MDU) + _count(logs, address(boys), T_BMDU), 0);

        // canary rung
        string memory beforeRung = boys.tokenURI(1);
        vm.recordLogs();
        _breakRung(1);
        logs = vm.getRecordedLogs();
        assertTrue(keccak256(bytes(beforeRung)) != keccak256(bytes(boys.tokenURI(1))));
        assertEq(_count(logs, address(boys), T_MDU) + _count(logs, address(boys), T_BMDU), 0);
    }

    /// The listing shows "Sealed" + colour + this Seal's crystals. The buyer never gets that:
    /// on arrival it is Dormant/grey, and if the buyer seals it, the crystals differ. No ERC-5192
    /// locked() signal (the handoff's prescribed fix) exists.
    function test_sealedLookNeverTransfersToBuyer() public {
        string memory listed = renderer.svg(1, boys.seedOf(1), true, seal.keyHash(), 0);
        assertTrue(boys.isSealed(1));
        // Sale: Seal -> buyer EOA (as a 1271/Seaport fill or an execute would do).
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 1))), 0);
        assertFalse(boys.isSealed(1));
        string memory received = renderer.svg(1, boys.seedOf(1), false, bytes32(0), 0);
        assertTrue(keccak256(bytes(listed)) != keccak256(bytes(received)));
        Seal bobSeal = _sealFor(bytes("bob falcon"), bytes("bob backup"));
        vm.prank(bob);
        boys.transferFrom(bob, address(bobSeal), 1);
        string memory resealed = renderer.svg(1, boys.seedOf(1), true, bobSeal.keyHash(), 0);
        assertTrue(keccak256(bytes(listed)) != keccak256(bytes(resealed)));
        assertFalse(boys.supportsInterface(0xb45a3c0e)); // ERC-5192
    }

    // =====================================================================================
    // 6. Signed executes are bearer instruments held by whoever relays them.
    // =====================================================================================

    /// Alice signs "give Boy #1 to Bob" with a long deadline; the relayer holds it. Later she
    /// signs a replacement at the same nonce. The relayer chooses which one lands. Meanwhile any
    /// already-signed later-nonce message (e.g. a cancelRecovery) is blocked while it holds n.
    function test_relayerHoldsAndChoosesSameNonce() public {
        uint256 n = seal.nonce();
        Seal.Call[] memory m1 = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 1)));
        uint256 longDeadline = vm.getBlockTimestamp() + 365 days;
        bytes memory s1 = _signExec(seal, alicePk, m1, longDeadline, 0);

        // Alice changes her mind: signs a no-op replacement at the same nonce (also via relayer).
        Seal.Call[] memory m2 = _call(address(seal), 0, abi.encodeCall(Seal.cancelRecovery, ()));
        bytes memory s2 = _signExec(seal, alicePk, m2, vm.getBlockTimestamp() + 1 hours, 0);

        // A pre-signed next-nonce message cannot land while nonce n is held.
        bytes32 dNext = seal.executeDigest(m2, longDeadline, 0, n + 1);
        bytes memory sNext = falcon.sign(alicePk, abi.encodePacked(dNext));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(m2, longDeadline, 0, alicePk, sNext);

        // Months later the relayer (or whoever stole its queue) submits the OLD one.
        vm.warp(vm.getBlockTimestamp() + 200 days);
        vm.prank(relayer);
        seal.execute(m1, longDeadline, 0, alicePk, s1);
        assertEq(boys.ownerOf(1), bob);
        vm.expectRevert(); // replacement is dead (expired / nonce moved)
        seal.execute(m2, vm.getBlockTimestamp(), 0, alicePk, s2);
        assertEq(seal.nonce(), n + 1);
    }

    // =====================================================================================
    // 7. Misc measurements.
    // =====================================================================================

    function test_measure_tokenURIGas() public {
        _breakRung(1);
        uint256 g = gasleft();
        boys.tokenURI(1);
        emit log_named_uint("tokenURI gas (sealed, 1 rung fallen)", g - gasleft());
    }

    /// ERC-1271 approvals leave no on-chain trace until used: a phished order signature can be
    /// filled with zero prior events from the Seal.
    function test_erc1271_signingIsInvisibleOnChain() public {
        bytes32 orderHash = keccak256("phished order: Boy #1 for 0 ETH");
        vm.recordLogs();
        bytes memory sig = falcon.sign(alicePk, abi.encodePacked(seal.erc1271Digest(orderHash)));
        bytes4 r = seal.isValidSignature(orderHash, abi.encode(alicePk, sig));
        assertEq(r, IERC1271.isValidSignature.selector);
        assertEq(vm.getRecordedLogs().length, 0);
    }
}
