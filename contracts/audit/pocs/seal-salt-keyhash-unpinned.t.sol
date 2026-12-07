// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";

/// PoC for "seal-salt-keyhash-unpinned" (test-adequacy finding, not a live bug).
///
/// The shipped SealFactory is correct: `_salt` hashes (keyHash, backupAlg, backupKeyHash), so a
/// Seal's address is bound to its Falcon key. The finding is that NOTHING in the 61-test suite (or
/// the invariant handler, whose Seals all have distinct backup keys) would notice if keyHash were
/// dropped from the salt (mutant F16). `test_create_addressIsPredictable` compares
/// factory.sealAddress with the created address, and both go through the same `_salt`.
///
/// F16Factory below is SealFactory verbatim except for that one line. The first two tests PASS to
/// show (1) the existing predictability test cannot tell F16 from the real factory and (2) what F16
/// would allow: an attacker front-runs createSeal with its own Falcon key and the victim's backup
/// hash, lands on the victim's predicted address and takes the Boys minted there.
///
/// The third test is the missing guard (the killer). It PASSES on the shipped factory and FAILS if
/// F16 is applied to src/seal/SealFactory.sol.
contract F16Factory {
    uint8 public constant FALCON = 1;
    bytes32 internal constant CREATE_TAG = keccak256("QB-SEAL-v1:create");

    VerifierRegistry public immutable registry;
    address public immutable implementation;
    mapping(address seal => bool) public isSeal;

    error BadBackup();
    error BadSignature();
    error SealExists();

    constructor(VerifierRegistry registry_) {
        registry = registry_;
        implementation = address(new Seal(registry_, address(this)));
    }

    function sealAddress(bytes32 keyHash, uint8 backupAlg, bytes32 backupKeyHash) public view returns (address) {
        return Clones.predictDeterministicAddress(implementation, _salt(keyHash, backupAlg, backupKeyHash));
    }

    function createDigest(bytes32 keyHash, uint8 backupAlg, bytes32 backupKeyHash) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                CREATE_TAG,
                block.chainid,
                address(this),
                sealAddress(keyHash, backupAlg, backupKeyHash),
                keyHash,
                backupAlg,
                backupKeyHash
            )
        );
    }

    function createSeal(
        bytes calldata publicKey,
        uint8 backupAlg,
        bytes32 backupKeyHash,
        bytes calldata possessionSignature
    ) external returns (address seal) {
        if (backupAlg == FALCON || backupKeyHash == 0 || registry.verifierOf(backupAlg) == address(0)) {
            revert BadBackup();
        }
        bytes32 keyHash = keccak256(publicKey);
        if (isSeal[sealAddress(keyHash, backupAlg, backupKeyHash)]) revert SealExists();
        bytes32 digest = createDigest(keyHash, backupAlg, backupKeyHash);
        if (!registry.verify(FALCON, publicKey, abi.encodePacked(digest), possessionSignature)) revert BadSignature();

        seal = Clones.cloneDeterministic(implementation, _salt(keyHash, backupAlg, backupKeyHash));
        Seal(payable(seal)).initialize(keyHash, backupAlg, backupKeyHash);
        isSeal[seal] = true;
    }

    // MUTANT F16: keyHash removed from the salt.
    function _salt(bytes32, uint8 backupAlg, bytes32 backupKeyHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(backupAlg, backupKeyHash));
    }
}

contract SealSaltKeyHashUnpinnedPoC is Base {
    bytes victimPk = bytes("victim falcon");
    bytes victimBackupPk = bytes("victim slh-dsa backup");
    bytes attackerPk = bytes("attacker falcon");
    address attacker = makeAddr("attacker");

    /// (1) The existing test, run verbatim against the F16 factory: it still passes.
    function test_existingPredictabilityTest_cannotSeeF16() public {
        F16Factory f16 = new F16Factory(registry);
        bytes memory pk = bytes("carol falcon");
        bytes memory bk = bytes("carol backup");
        address predicted = f16.sealAddress(keccak256(pk), SLH, keccak256(bk));
        assertEq(predicted.code.length, 0);
        bytes memory sig = falcon.sign(pk, abi.encodePacked(f16.createDigest(keccak256(pk), SLH, keccak256(bk))));
        Seal s = Seal(payable(f16.createSeal(pk, SLH, keccak256(bk), sig)));
        assertEq(address(s), predicted);
        assertTrue(f16.isSeal(predicted));
        assertEq(s.keyHash(), keccak256(pk));
        assertEq(s.backupAlg(), SLH);
        assertEq(s.backupKeyHash(), keccak256(bk));
    }

    /// (2) What F16 would allow: front-run hijack of a counterfactual Seal and theft of its Boys.
    function test_F16_attackerHijacksVictimsPredictedSeal() public {
        F16Factory f16 = new F16Factory(registry);
        bytes32 bh = keccak256(victimBackupPk);

        // Victim mints straight into her predicted Seal (README step 1-2).
        address victimSeal = f16.sealAddress(keccak256(victimPk), SLH, bh);
        _mint(victimSeal, 2);
        assertEq(boys.ownerOf(1), victimSeal);

        // Victim's createSeal is in the mempool; the attacker copies bh and front-runs with its OWN key.
        bytes memory victimSig =
            falcon.sign(victimPk, abi.encodePacked(f16.createDigest(keccak256(victimPk), SLH, bh)));
        bytes memory attackerSig =
            falcon.sign(attackerPk, abi.encodePacked(f16.createDigest(keccak256(attackerPk), SLH, bh)));
        vm.prank(attacker);
        address made = f16.createSeal(attackerPk, SLH, bh, attackerSig);
        assertEq(made, victimSeal, "attacker's Seal landed on the victim's address");
        assertEq(Seal(payable(made)).keyHash(), keccak256(attackerPk), "controlled by the attacker's key");

        // Victim's own transaction now reverts.
        vm.expectRevert(F16Factory.SealExists.selector);
        f16.createSeal(victimPk, SLH, bh, victimSig);

        // The attacker moves the victim's Boys out with its own Falcon signature.
        _exec(Seal(payable(made)), attackerPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (made, attacker, 1))), 0);
        _exec(Seal(payable(made)), attackerPk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (made, attacker, 2))), 0);
        assertEq(boys.ownerOf(1), attacker);
        assertEq(boys.ownerOf(2), attacker);
    }

    /// (3) The missing guard, run against the SHIPPED factory. Passes today; fails under F16.
    function test_shippedFactory_addressBindsFalconKey() public {
        bytes32 kh = keccak256(victimPk);
        bytes32 bh = keccak256(victimBackupPk);
        address victimSeal = factory.sealAddress(kh, SLH, bh);

        // Golden: pin the salt layout (keyHash, backupAlg, backupKeyHash).
        assertEq(
            victimSeal,
            Clones.predictDeterministicAddress(factory.implementation(), keccak256(abi.encode(kh, SLH, bh)), address(factory))
        );

        _mint(victimSeal, 1);

        // Same front-run against the shipped factory: lands elsewhere.
        bytes memory attackerSig =
            falcon.sign(attackerPk, abi.encodePacked(factory.createDigest(keccak256(attackerPk), SLH, bh)));
        vm.prank(attacker);
        address made = factory.createSeal(attackerPk, SLH, bh, attackerSig);
        assertTrue(made != victimSeal, "attacker key must not reach the victim's address");
        assertFalse(factory.isSeal(victimSeal));
        assertEq(victimSeal.code.length, 0);

        // The victim can still create her Seal, and she controls the Boy.
        Seal s = _sealFor(victimPk, victimBackupPk);
        assertEq(address(s), victimSeal);
        assertEq(s.keyHash(), kh);
        assertEq(boys.ownerOf(1), victimSeal);
    }
}
