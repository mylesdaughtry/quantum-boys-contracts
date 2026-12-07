// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";

/// PoC for "backup-key-never-proven".
///
/// The Falcon key must prove possession at createSeal and rotateKey, so a broken Falcon key can
/// never get a Seal. The backup key (the only way back if the Falcon key is lost) is taken as a
/// bare hash at createSeal and setBackup. A broken backup commitment is accepted silently, and
/// the first time it meets the verifier is startRecovery, after the Falcon key is already gone.
///
/// Each test PASSES while the problem exists. (The mock verifier is test-only; its forgeability
/// is not part of this finding and is not used here: every signature is made with the right key.)
contract BackupKeyNeverProvenPoC is Base {
    bytes newFalconPk = bytes("alice new falcon public key");

    /// Signs a recovery for `seal` with the backup key, the way the offline backup tool would.
    function _recoverySig(Seal seal, bytes memory backupPk, bytes memory newPk) internal view returns (bytes memory) {
        return slh.sign(backupPk, abi.encodePacked(seal.recoveryDigest(keccak256(newPk), seal.recoveryNonce())));
    }

    /// The Seal is frozen for good: nobody can change its key, so its Boy and ETH can never move.
    function _assertFrozen(Seal seal, bytes32 keyHashBefore) internal {
        assertEq(seal.keyHash(), keyHashBefore, "Falcon key unchanged");
        assertEq(seal.pendingKeyHash(), bytes32(0), "no recovery could be started");
        bytes memory pop = _possession(seal, newFalconPk);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(newFalconPk, pop);
        // The only other ways to change the key need the (lost) Falcon key, via execute.
        vm.expectRevert(Seal.NotSelf.selector);
        seal.rotateKey(newFalconPk, "");
        vm.expectRevert(Seal.NotSelf.selector);
        seal.setBackup(SLH, keccak256(aliceBackupPk));
        assertEq(boys.ownerOf(1), address(seal), "Boy stuck in the Seal");
        assertTrue(boys.isSealed(1));
        assertEq(address(seal).balance, 1 ether, "ETH stuck in the Seal");
    }

    /// 1) A wallet bug commits keccak(hex string of the SLH-DSA key) instead of keccak(raw key).
    ///    createSeal accepts it. A Boy and 1 ETH go in. The Falcon key is lost. The real backup
    ///    key can never start a recovery.
    function test_PoC_misEncodedBackupHashAccepted_thenPermanentLockout() public {
        bytes32 wrongBackupHash = keccak256(bytes(vm.toString(aliceBackupPk))); // "0x616c..." not raw bytes
        assertTrue(wrongBackupHash != keccak256(aliceBackupPk));

        // Contrast: the same mistake on the Falcon key is caught at creation.
        bytes memory hexFalconPk = bytes(vm.toString(alicePk));
        bytes memory badPop =
            falcon.sign(alicePk, abi.encodePacked(factory.createDigest(keccak256(hexFalconPk), SLH, keccak256(aliceBackupPk))));
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(hexFalconPk, SLH, keccak256(aliceBackupPk), badPop);

        // The backup mistake is not.
        bytes memory pop = falcon.sign(alicePk, abi.encodePacked(factory.createDigest(keccak256(alicePk), SLH, wrongBackupHash)));
        Seal seal = Seal(payable(factory.createSeal(alicePk, SLH, wrongBackupHash, pop)));
        assertTrue(factory.isSeal(address(seal)), "accepted as a real Seal");

        _mint(address(seal), 1);
        vm.deal(address(seal), 1 ether);
        assertTrue(boys.isSealed(1));
        bytes32 keyHashBefore = seal.keyHash();

        // Months later the browser storage holding the Falcon key is wiped. The holder brings the
        // real backup key: every recovery attempt fails.
        bytes memory sig = _recoverySig(seal, aliceBackupPk, newFalconPk);
        vm.expectRevert(Seal.WrongKey.selector);
        seal.startRecovery(keccak256(newFalconPk), aliceBackupPk, sig);

        _assertFrozen(seal, keyHashBefore);
    }

    /// 2) The offline backup tool signs in a different mode from the on-chain adapter (FIPS 205
    ///    "pure" signing prefixes 0x00 || len(ctx) || ctx; the adapter verifies the bare message,
    ///    as slh_verify_internal does). The hash is right, so createSeal is happy; the signature
    ///    never verifies.
    function test_PoC_signingModeMismatch_createSucceeds_recoveryAlwaysFails() public {
        Seal seal = _aliceSeal(); // correct backup hash
        _mint(address(seal), 1);
        vm.deal(address(seal), 1 ether);
        bytes32 keyHashBefore = seal.keyHash();

        // Falcon key lost. The backup tool signs M' = 0x00 || 0x00 || M (pure mode, empty context).
        bytes memory m = abi.encodePacked(seal.recoveryDigest(keccak256(newFalconPk), seal.recoveryNonce()));
        bytes memory pureSig = slh.sign(aliceBackupPk, bytes.concat(hex"0000", m));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(keccak256(newFalconPk), aliceBackupPk, pureSig);

        _assertFrozen(seal, keyHashBefore);
    }

    /// 3) A backup rotation ceremony commits a typo through setBackup. It is accepted, the old
    ///    (working) backup is gone, and the new real backup key cannot recover either.
    function test_PoC_setBackupAcceptsUnprovenHash() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        vm.deal(address(seal), 1 ether);
        bytes32 keyHashBefore = seal.keyHash();

        bytes memory newBackupPk = bytes("alice new slh-dsa backup public key");
        bytes32 typo = keccak256("alice new slh-dsa backup public kee");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (SLH, typo))), 0);
        assertEq(seal.backupKeyHash(), typo, "unproven backup hash accepted");

        // Falcon key lost. Neither the new real backup nor the old one can start a recovery.
        bytes memory sigNew = _recoverySig(seal, newBackupPk, newFalconPk);
        vm.expectRevert(Seal.WrongKey.selector);
        seal.startRecovery(keccak256(newFalconPk), newBackupPk, sigNew);
        bytes memory sigOld = _recoverySig(seal, aliceBackupPk, newFalconPk);
        vm.expectRevert(Seal.WrongKey.selector);
        seal.startRecovery(keccak256(newFalconPk), aliceBackupPk, sigOld);

        _assertFrozen(seal, keyHashBefore);
    }
}
