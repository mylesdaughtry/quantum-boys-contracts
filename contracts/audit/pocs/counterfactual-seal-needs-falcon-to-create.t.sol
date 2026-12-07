// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";

/// PoC: counterfactual-seal-needs-falcon-to-create
///
/// A Seal's address is known before it exists (factory.sealAddress), and QuantumBoys.mint uses
/// _mint, so Boys (and ETH) can be sent to a Seal address that has no code yet. The only way to
/// put code there is createSeal, which needs a Falcon possession signature. The backup key, even
/// though it is committed in the CREATE2 salt, cannot deploy the Seal. So:
///   (1) Falcon key lost before createSeal  -> Boy stuck forever, backup is useless.
///   (2) Falcon key mistyped/corrupted when the address was computed -> Boy stuck forever,
///       and the factory's "a mistyped key can't produce a Seal nobody can use" check never ran.
/// Meanwhile the Boy shows as unsealed (isSealed == false).
///
/// Note: MockPQVerifier signatures are forgeable by design (test only). "Lost key" is modelled
/// by the holder only being able to produce signatures with the keys they still hold.
contract CounterfactualSealNeedsFalconToCreatePoC is Base {
    uint256 constant ID = 1;

    /// Every path the backup-key holder has to put code at `predicted`. Pre-fix there is only
    /// createSeal (Falcon-only). The low-level probe also tries a backup-signed creation entry
    /// point, which does not exist before the fix.
    function _backupHolderTriesToDeploy(bytes32 keyHash, bytes memory backupPk) internal {
        bytes32 backupHash = keccak256(backupPk);
        bytes32 digest = factory.createDigest(keyHash, SLH, backupHash);
        bytes memory backupSig = slh.sign(backupPk, abi.encodePacked(digest));

        // createSeal is the only creation path and it checks a FALCON signature. Without the Falcon
        // secret key, the best the holder can hand in is the backup signature; it is refused.
        // (Only tried when the holder knows Falcon public-key bytes that hash to keyHash.)
        if (keyHash == keccak256(alicePk)) {
            vm.expectRevert(SealFactory.BadSignature.selector);
            factory.createSeal(alicePk, SLH, backupHash, backupSig);
        }

        // Probe for a backup-authorized creation path (absent before the fix).
        (bool ok,) = address(factory).call(
            abi.encodeWithSignature(
                "createSealWithBackup(bytes32,uint8,bytes,bytes)", keyHash, SLH, backupPk, backupSig
            )
        );
        ok; // result is reflected in predicted.code.length below
    }

    /// (1) Falcon key lost before createSeal; the valid backup cannot rescue the Boy.
    function test_lostFalconKey_backupCannotDeploySeal_boyStuck() public {
        bytes32 keyHash = keccak256(alicePk);
        bytes32 backupHash = keccak256(aliceBackupPk);
        address predicted = factory.sealAddress(keyHash, SLH, backupHash);

        // Wallet mints straight into the (not yet created) Seal, and also parks some ETH there.
        _mint(predicted, 1);
        vm.prank(bob);
        (bool sent,) = predicted.call{value: 1 ether}("");
        assertTrue(sent);

        assertEq(boys.ownerOf(ID), predicted);
        assertEq(predicted.code.length, 0, "no Seal code yet");
        assertFalse(factory.isSeal(predicted));
        assertFalse(boys.isSealed(ID), "Boy shows as unsealed while parked");

        // --- the Falcon secret key is lost here; only the backup key remains ---
        _backupHolderTriesToDeploy(keyHash, aliceBackupPk);

        // Bad outcome: still no Seal, Boy and ETH sit at a codeless address nobody can control.
        assertEq(predicted.code.length, 0, "backup could not deploy the Seal");
        assertFalse(factory.isSeal(predicted));
        assertEq(boys.ownerOf(ID), predicted);
        assertEq(predicted.balance, 1 ether);
        assertFalse(boys.isSealed(ID));
    }

    /// (2) Falcon public key corrupted when the address was computed. The holder's real key can
    /// never sign for the corrupted key, so createSeal can never run for that address.
    function test_mistypedFalconKey_counterfactualBypassesPossessionCheck_boyStuck() public {
        bytes memory corruptedPk = bytes("alice falcon public kez"); // one byte off
        bytes32 badHash = keccak256(corruptedPk);
        bytes32 backupHash = keccak256(aliceBackupPk);
        address predicted = factory.sealAddress(badHash, SLH, backupHash);

        _mint(predicted, 1);
        assertEq(boys.ownerOf(ID), predicted);
        assertEq(predicted.code.length, 0);

        // The holder's real Falcon key signs the create digest for the address they used. The
        // factory checks it against the corrupted key and refuses (this is exactly the typo
        // check, but it runs only after the Boy already went to the address).
        bytes memory realKeySig =
            falcon.sign(alicePk, abi.encodePacked(factory.createDigest(badHash, SLH, backupHash)));
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(corruptedPk, SLH, backupHash, realKeySig);

        // Creating the Seal for the real key works, but at a different address.
        Seal real = _aliceSeal();
        assertTrue(address(real) != predicted);

        // The backup key (correct) cannot deploy the Seal either.
        _backupHolderTriesToDeploy(badHash, aliceBackupPk);

        assertEq(predicted.code.length, 0, "backup could not deploy the Seal");
        assertEq(boys.ownerOf(ID), predicted, "Boy stuck at the corrupted-key address");
        assertFalse(boys.isSealed(ID));
    }

    /// Contrast: once the Seal exists, the same lost Falcon key is recoverable by the backup.
    /// The asymmetry is only about *when* the Falcon key goes missing.
    function test_contrast_deployedSealIsRecoverableByBackup() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        assertTrue(boys.isSealed(ID));

        // Falcon key lost; backup recovers to a new key.
        bytes memory newPk = bytes("alice replacement falcon");
        bytes memory sig =
            slh.sign(aliceBackupPk, abi.encodePacked(seal.recoveryDigest(keccak256(newPk), seal.recoveryNonce())));
        seal.startRecovery(keccak256(newPk), aliceBackupPk, sig);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(newPk, _possession(seal, newPk));

        _exec(seal, newPk, _call(address(boys), 0, abi.encodeWithSignature(
            "transferFrom(address,address,uint256)", address(seal), bob, ID)), 0);
        assertEq(boys.ownerOf(ID), bob);
    }
}
