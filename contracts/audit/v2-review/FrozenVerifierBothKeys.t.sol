// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {AlwaysTrueVerifier} from "../mocks/MockPQVerifier.sol";

/// REVIEW FINDING 1. executeWithBoth ignores the registry. When both keys sit on the same verifier
/// (or the same algorithm), a frozen verifier still authorizes everything through executeWithBoth.
/// Both tests pass only while the bug exists.
contract FrozenVerifierBothKeysTest is Base {
    /// Realistic path: Falcon is deprecated, the holder follows the documented escape (recovery
    /// onto "any trusted verifier"), which can only be SLH-DSA, so both keys end on `slh`. Later the
    /// SLH verifier is found broken and frozen. The mock models "broken": anyone who has seen the
    /// public keys (they are in past calldata) can produce signatures.
    function test_frozenSlh_stillAuthorizesExecuteWithBoth_afterFalconEscape() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);

        _deprecate(FALCON);
        bytes memory postBreakPk = bytes("alice post-break slh main key");
        Seal.Key memory nm = _key(address(slh), postBreakPk);
        Seal.Key memory none;
        seal.startRecovery(nm, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, 0)));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(postBreakPk, _possession(seal, address(slh), postBreakPk), "", "");
        assertEq(_mainVerifier(seal), address(slh));
        assertEq(_backupVerifier(seal), address(slh));

        // SLH verifier found broken: the council freezes it at once.
        _freeze(address(slh));
        assertFalse(seal.isProtected());

        // The single-key path is closed, as intended...
        address thief = makeAddr("thief");
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1)));
        Seal.Terms memory terms = _terms(0);
        bytes32 d1 = seal.executeDigest(calls, terms, seal.nonce());
        bytes memory forged1 = _sign(address(slh), postBreakPk, d1);
        vm.prank(thief);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.execute(calls, terms, postBreakPk, forged1);

        // ...but the frozen verifier still authorizes the both-keys path: two forgeries suffice.
        bytes32 d = seal.executeWithBothDigest(calls, terms, seal.nonce());
        vm.prank(thief);
        seal.executeWithBoth(
            calls, terms, postBreakPk, _sign(address(slh), postBreakPk, d), aliceBackupPk, _sign(address(slh), aliceBackupPk, d)
        );
        assertEq(boys.ownerOf(1), thief, "frozen verifier moved a sealed Boy");
    }

    /// The factory also accepts a fresh Seal with the main key on the SLH verifier, so both keys
    /// share one verifier from day one. Once that verifier is frozen, it accepts anything here.
    function test_factoryAllowsBothKeysOnOneVerifier_freezeDoesNotHelp() public {
        _mint(alice, 1); // during the sale; the listing below waits 30 days
        AlwaysTrueVerifier brokenSlh = new AlwaysTrueVerifier();
        _listAndWait(address(brokenSlh), SLH);
        Seal.Key memory main = _key(address(brokenSlh), bytes("k1"));
        Seal.Key memory backup = _key(address(brokenSlh), bytes("k2"));
        Seal seal = Seal(payable(factory.createSeal(main, bytes("k1"), hex"", backup, bytes("k2"), hex"")));
        vm.prank(alice);
        boys.transferFrom(alice, address(seal), 1);

        _freeze(address(brokenSlh));
        address thief = makeAddr("thief");
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1)));
        vm.prank(thief);
        seal.executeWithBoth(calls, _terms(0), bytes("k1"), hex"", bytes("k2"), hex"");
        assertEq(boys.ownerOf(1), thief);
    }
}
