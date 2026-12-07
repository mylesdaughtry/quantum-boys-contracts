// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";

/// PoC: SealFactory.sealAddress() (and createDigest()) answer for backup parameters that
/// createSeal() will always refuse. Boys minted to such a predicted "Seal" address are owned by an
/// address with no code that can never get code, so nobody can ever move them.
contract SealAddressPredictsUncreatableSealsPoC is Base {
    bytes carolPk = bytes("carol falcon public key");
    bytes32 carolBackupHash = keccak256("carol backup public key");

    /// Mints 3 Boys to sealAddress(kh, alg, bh), then shows the Seal can't be created there,
    /// even by the real key holder with a valid possession signature.
    function _depositThenTryCreate(uint8 alg, bytes32 bh) internal returns (address predicted) {
        bytes32 kh = keccak256(carolPk);

        // The view functions answer without complaint.
        predicted = factory.sealAddress(kh, alg, bh);
        bytes32 digest = factory.createDigest(kh, alg, bh);
        bytes memory sig = falcon.sign(carolPk, abi.encodePacked(digest)); // valid possession proof

        // A wallet trusts the prediction and mints straight into the "Seal" (README step 1-2).
        uint256 first = boys.totalMinted() + 1;
        _mint(predicted, 3);
        for (uint256 id = first; id < first + 3; ++id) assertEq(boys.ownerOf(id), predicted);

        // The key holder now tries to create the Seal there: always refused.
        vm.expectRevert(SealFactory.BadBackup.selector);
        factory.createSeal(carolPk, alg, bh, sig);

        // Bad outcome: Boys sit at an address with no code, not a Seal, not sealed.
        assertEq(predicted.code.length, 0);
        assertFalse(factory.isSeal(predicted));
        for (uint256 id = first; id < first + 3; ++id) {
            assertEq(boys.ownerOf(id), predicted);
            assertFalse(boys.isSealed(id));
        }
    }

    /// Permanent: a Falcon backup is refused by createSeal forever (constant check).
    function test_poc_falconBackup_boysStuckForever() public {
        _depositThenTryCreate(FALCON, carolBackupHash);
    }

    /// Permanent: a zero backup hash is refused by createSeal forever (constant check).
    function test_poc_zeroBackupHash_boysStuckForever() public {
        _depositThenTryCreate(SLH, bytes32(0));
    }

    /// Stuck until the governor registers an ML-DSA-87 verifier (30-day timelock), or forever if it
    /// never does. Seal.sol advertises ML-DSA-87 as a backup family; the launch registry lacks it.
    function test_poc_mldsaBackup_boysStuckWhileNoVerifier() public {
        assertEq(registry.verifierOf(MLDSA), address(0));
        _depositThenTryCreate(MLDSA, carolBackupHash);
    }

    /// Control: the same flow with valid parameters works, so the loss above is caused only by the
    /// prediction accepting parameters that creation rejects.
    function test_control_validParams_sealCreatedAtPrediction() public {
        bytes32 kh = keccak256(carolPk);
        address predicted = factory.sealAddress(kh, SLH, carolBackupHash);
        _mint(predicted, 1);
        bytes memory sig = falcon.sign(carolPk, abi.encodePacked(factory.createDigest(kh, SLH, carolBackupHash)));
        address seal = factory.createSeal(carolPk, SLH, carolBackupHash, sig);
        assertEq(seal, predicted);
        assertTrue(boys.isSealed(1));
    }
}
