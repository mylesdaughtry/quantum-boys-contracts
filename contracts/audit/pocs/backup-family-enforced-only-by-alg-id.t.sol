// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";

/// PoC for "backup-family-enforced-only-by-alg-id".
///
/// The docs say the backup key "must be a different scheme from Falcon" (README) and is "of a
/// different family" (Seal.sol). The code only checks `backupAlg != 1`. The registry gives an
/// alg id no meaning beyond "whatever verifier the governor (or deployer) put there", so a Falcon
/// verifier under any other id is accepted as a backup, and the backup key can even be the very
/// same key as the main Falcon key.
///
/// Each test PASSES while the problem exists. The mock verifier is test-only; its forgeability is
/// not used: every signature here is made with the right key.
contract BackupFamilyEnforcedOnlyByAlgIdPoC is Base {
    uint8 constant FALCON_ALIAS = 4;

    Seal council;
    bytes councilPk = bytes("council falcon");
    bytes carolPk = bytes("carol falcon public key");

    function setUp() public override {
        super.setUp();
        council = _sealFor(councilPk, bytes("council backup"));
        registry.setGovernor(address(council));
    }

    /// 1) The governor registers the Falcon verifier itself as a "new algorithm" 4. After the
    ///    30-day timelock anyone activates it. A Seal can then use its own Falcon key as backup.
    function test_PoC_falconUnderNewId_acceptedAsBackup_sameKey() public {
        _exec(
            council,
            councilPk,
            _call(
                address(registry),
                0,
                abi.encodeCall(VerifierRegistry.propose, (FALCON_ALIAS, address(falcon), _kat(falcon)))
            ),
            0
        );
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON_ALIAS);
        assertEq(registry.verifierOf(FALCON_ALIAS), registry.verifierOf(FALCON), "alg 4 is the Falcon verifier");

        // createSeal with backup = (alg 4, the same Falcon key) succeeds.
        bytes32 kh = keccak256(carolPk);
        bytes memory pop = falcon.sign(carolPk, abi.encodePacked(factory.createDigest(kh, FALCON_ALIAS, kh)));
        Seal seal = Seal(payable(factory.createSeal(carolPk, FALCON_ALIAS, kh, pop)));
        assertTrue(factory.isSeal(address(seal)));
        assertEq(seal.backupAlg(), FALCON_ALIAS);
        assertEq(seal.backupKeyHash(), seal.keyHash(), "backup key == main Falcon key");
        assertEq(registry.verifierOf(seal.backupAlg()), address(falcon), "backup is checked by the Falcon verifier");

        // The same Falcon key, signing with Falcon, starts a recovery as the "backup".
        bytes memory nextPk = bytes("carol next falcon key");
        bytes32 nextHash = keccak256(nextPk);
        bytes memory recSig =
            falcon.sign(carolPk, abi.encodePacked(seal.recoveryDigest(nextHash, seal.recoveryNonce())));
        seal.startRecovery(nextHash, carolPk, recSig);
        assertEq(seal.pendingKeyHash(), nextHash, "recovery started by a Falcon signature from the main key");

        // setBackup accepts the same thing on an existing Seal.
        Seal a = _aliceSeal();
        _exec(a, alicePk, _call(address(a), 0, abi.encodeCall(Seal.setBackup, (FALCON_ALIAS, keccak256(alicePk)))), 0);
        assertEq(a.backupKeyHash(), a.keyHash(), "setBackup: backup key == main Falcon key");
        assertEq(registry.verifierOf(a.backupAlg()), address(falcon));
    }

    /// 2) Careless deployer: the Falcon verifier is registered under alg 2 (the "SLH-DSA" id) at
    ///    deploy. createSeal with backupAlg = SLH and the main key as backup succeeds.
    function test_PoC_falconRegisteredAsSlhId_acceptedAsBackup() public {
        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(falcon);
        vs[1] = address(falcon); // the alg-1 contract again
        VerifierRegistry.KnownAnswer[] memory kats = new VerifierRegistry.KnownAnswer[](2);
        kats[0] = _kat(falcon);
        kats[1] = _kat(falcon);
        VerifierRegistry r = new VerifierRegistry(algs, vs, kats);
        SealFactory f = new SealFactory(r);

        bytes32 kh = keccak256(carolPk);
        bytes memory pop = falcon.sign(carolPk, abi.encodePacked(f.createDigest(kh, SLH, kh)));
        Seal seal = Seal(payable(f.createSeal(carolPk, SLH, kh, pop)));
        assertEq(seal.backupKeyHash(), seal.keyHash(), "backup key == main Falcon key");
        assertEq(r.verifierOf(SLH), r.verifierOf(FALCON), "'SLH-DSA' id points at the Falcon verifier");
    }
}
