// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";

/// Audit run 3 (2026-12-08): the two contract findings, each as the audit described it, plus the
/// cases the fixes must keep working. See audit/FUSED-AUDIT-2026-12-08-run3.md.
contract AuditRun3Test is Base {
    address constant THIEF = address(0x7417);

    // ------------------------------------------------------------ QB-22: blind listings in the box

    function _listOrder(Seal seal, uint256 id, uint256 price, bool blind) internal returns (Queued memory) {
        return _queue(seal, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (id, price, vm.getBlockTimestamp() + 30 days, blind))));
    }

    function _failsWith(bytes4 err) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(err));
    }

    /// The audit's case: a holder signs a blind-priced listing in the box; the reveal happens while
    /// it waits; nobody can then run it and buy the Boy at the blind price.
    function test_qb22_blindListingOrderNeverRunsAfterTheReveal() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _listOrder(seal, 1, 0.02 ether, true);
        _sellOut();
        _reveal();
        vm.warp(vm.getBlockTimestamp() + WAIT);
        vm.expectRevert(_failsWith(QuantumBoys.RevealChanged.selector));
        _run(seal, q);
        (address seller,,,,) = boys.listings(1);
        assertEq(seller, address(0), "not listed");
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// Run between scheduling and the reveal, it is refused too (and stays refused after).
    function test_qb22_blindListingOrderRefusedOnceTheRevealIsScheduled() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _listOrder(seal, 1, 0.02 ether, true);
        _sellOut();
        boys.startReveal();
        vm.warp(vm.getBlockTimestamp() + WAIT);
        vm.expectRevert(_failsWith(QuantumBoys.RevealPending.selector));
        _run(seal, q);
    }

    /// Before the reveal is scheduled, a blind listing order runs as before.
    function test_qb22_blindListingOrderRunsBeforeTheReveal() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _listOrder(seal, 1, 0.02 ether, true);
        vm.warp(vm.getBlockTimestamp() + WAIT);
        _run(seal, q);
        (address seller,,,, bool blind) = boys.listings(1);
        assertEq(seller, address(seal));
        assertTrue(blind);
    }

    /// The flag must match: nobody can claim to have seen art that isn't revealed, and after the
    /// reveal a listing is priced with the art in view.
    function test_qb22_flagMustMatchTheReveal() public {
        _mint(alice, 2);
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.RevealChanged.selector);
        boys.list(1, 1 ether, vm.getBlockTimestamp() + 1 days, false);
        _sellOut();
        _reveal();
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.RevealChanged.selector);
        boys.list(1, 1 ether, vm.getBlockTimestamp() + 1 days, true);
        vm.prank(alice);
        boys.list(1, 1 ether, vm.getBlockTimestamp() + 1 days, false);
        (address seller,,,, bool blind) = boys.listings(1);
        assertEq(seller, alice);
        assertFalse(blind);
    }

    /// A listing order signed after the reveal runs normally.
    function test_qb22_listingOrderSignedAfterTheRevealRuns() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _sellOut();
        _reveal();
        Queued memory q = _listOrder(seal, 1, 0.5 ether, false);
        vm.warp(vm.getBlockTimestamp() + WAIT);
        _run(seal, q);
        (address seller,,,,) = boys.listings(1);
        assertEq(seller, address(seal));
    }

    // ------------------------------------------------------------ QB-24: one frozen half

    /// SLH-DSA frozen, a THIEF holds the main key: forging the backup half no longer makes the
    /// main key alone "both keys".
    function test_qb24_mainKeyThiefCannotForgeAFrozenBackupHalf() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _freeze(address(slh));
        Seal.Call[] memory steal = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), THIEF, 1)));
        Seal.Terms memory t = _terms(0);
        bytes32 d = seal.executeWithBothDigest(steal, t, seal.bothNonce());
        bytes memory realMain = _sign(address(falcon), alicePk, d);
        bytes memory forgedBackup = _sign(address(slh), aliceBackupPk, d); // the mock lets anyone sign, as a broken verifier would
        vm.prank(THIEF);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(steal, t, alicePk, realMain, aliceBackupPk, forgedBackup);
        assertEq(boys.ownerOf(1), address(seal));
        // ERC-1271 refuses the same pair
        bytes32 h = keccak256("a permit");
        bytes32 hd = seal.erc1271Digest(h);
        bytes memory both = abi.encode(alicePk, _sign(address(falcon), alicePk, hd), aliceBackupPk, _sign(address(slh), aliceBackupPk, hd));
        assertEq(seal.isValidSignature(h, both), bytes4(0xffffffff));
    }

    /// Falcon frozen, a THIEF holds the backup key: forging the main half no longer skips the
    /// 7-day recovery the owner can watch.
    function test_qb24_backupKeyThiefCannotForgeAFrozenMainHalf() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _freeze(address(falcon));
        Seal.Call[] memory steal = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), THIEF, 1)));
        Seal.Terms memory t = _terms(0);
        bytes32 d = seal.executeWithBothDigest(steal, t, seal.bothNonce());
        bytes memory forgedMain = _sign(address(falcon), alicePk, d);
        bytes memory realBackup = _sign(address(slh), aliceBackupPk, d);
        vm.prank(THIEF);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(steal, t, alicePk, forgedMain, aliceBackupPk, realBackup);
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// The holder with both keys still gets out of each state, the slow way.
    function test_qb24_backupFrozen_holderMovesTheBackupThenActs() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _freeze(address(slh));
        // a main-key order through the box replaces the backup key on a sound verifier
        address slh2 = _newVerifier("a fixed slh-dsa verifier", SLH);
        bytes memory nbPk = bytes("alice backup after the break");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (_key(slh2, nbPk), nbPk, _possession(seal, slh2, nbPk)))));
        _execBoth(seal, alicePk, nbPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1))));
        assertEq(boys.ownerOf(1), alice);
    }

    function test_qb24_mainFrozen_holderRecoversThenActs() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _freeze(address(falcon));
        address falcon2 = _newVerifier("a fixed falcon verifier", FALCON);
        bytes memory newPk = bytes("alice after the break");
        _recoverOnto(seal, aliceBackupPk, falcon2, newPk);
        _execBoth(seal, newPk, aliceBackupPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1))));
        assertEq(boys.ownerOf(1), alice);
    }

    /// Both trusted: both keys act at once, as always; and ERC-1271 answers yes.
    function test_qb24_bothTrusted_bothKeysStillActAtOnce() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1))));
        assertEq(boys.ownerOf(1), alice);
        bytes32 h = keccak256("a permit");
        bytes32 hd = seal.erc1271Digest(h);
        bytes memory both = abi.encode(alicePk, _sign(address(falcon), alicePk, hd), aliceBackupPk, _sign(address(slh), aliceBackupPk, hd));
        assertEq(seal.isValidSignature(h, both), IERC1271.isValidSignature.selector);
    }

    function _newVerifier(string memory name, uint8 alg) internal returns (address v) {
        v = address(new MockPQVerifier(name));
        _listAndWait(v, alg);
    }
}

