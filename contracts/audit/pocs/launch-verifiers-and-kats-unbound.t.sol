// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {MockPQVerifier} from "../mocks/MockPQVerifier.sol";

/// PoC for "launch-verifiers-and-kats-unbound".
///
/// The registry constructor installs whatever verifier and known answer (KAT) the deployer passes,
/// with no timelock and no tie to real Falcon-512 / SLH-DSA test vectors. These tests show the four
/// consequences the claim lists. All of them PASS while the problem exists.
///
///   1. A launch that copies Base.t.sol (MockPQVerifier + its own KAT) deploys cleanly, and anyone
///      who reads a Seal's public key out of createSeal calldata can move its sealed Boy.
///   2. That launch KAT is then permanent for alg 1: a correct Falcon verifier can never replace the
///      mock, and Seals/factory hard-code alg 1 for Falcon, so the only way out is a full redeploy.
///   3. A registry with only Falcon (the README's plan only lists a Falcon verifier) makes
///      createSeal revert for every backup algorithm, and so no Seal can exist to be the governor.
///   4. The Falcon verifier registered under alg 2 is accepted: Seals get a "backup" that is just
///      another Falcon key, although README:55 / Seal.sol promise a different scheme.
contract LaunchVerifiersAndKatsUnboundPoC is Base {
    address attacker = makeAddr("attacker");

    // ------------------------------------------------------------------ 1. mock at launch

    function test_mockFalconAtLaunch_deploysAndAnyoneForges() public {
        // Base.setUp() is exactly the careless launch: alg 1 and 2 are MockPQVerifier, each with its
        // own self-made KAT. The constructor accepted it.
        assertEq(registry.verifierOf(FALCON), address(falcon));
        assertEq(MockPQVerifier(registry.verifierOf(FALCON)).domain(), keccak256("falcon"));

        // Alice makes a Seal (her Falcon public key is now public in calldata) and seals a Boy.
        Seal aliceSeal = _aliceSeal();
        _mint(address(aliceSeal), 1);
        uint256 id = boys.totalMinted();
        assertTrue(boys.isSealed(id));

        // The attacker only uses public data: the public key from the createSeal tx, and the live
        // verifier's own sign() helper.
        Seal.Call[] memory calls =
            _call(address(boys), 0, abi.encodeWithSignature("transferFrom(address,address,uint256)", address(aliceSeal), attacker, id));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 digest = aliceSeal.executeDigest(calls, deadline, 0, aliceSeal.nonce());
        bytes memory forged = MockPQVerifier(registry.verifierOf(FALCON)).sign(alicePk, abi.encodePacked(digest));

        vm.prank(attacker);
        aliceSeal.execute(calls, deadline, 0, alicePk, forged);

        assertEq(boys.ownerOf(id), attacker, "sealed Boy moved without Alice's Falcon key");
    }

    // ------------------------------------------------------------------ 2. launch KAT is permanent

    function test_mockKatAtLaunch_blocksEveryRealFalconReplacement() public {
        Seal council = _sealFor(bytes("council falcon"), bytes("council backup"));
        registry.setGovernor(address(council));

        // Stand-in for a correct Falcon-512 verifier (or the EIP-8052 precompile adapter): it does
        // not accept the mock's 40-byte pseudo-signature, so it cannot pass the stored KAT.
        MockPQVerifier realFalcon = new MockPQVerifier("NIST Falcon-512");
        VerifierRegistry.KnownAnswer memory none;
        vm.prank(address(council));
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        registry.propose(FALCON, address(realFalcon), none);

        // Only something that accepts the forgeable mock signature can ever pass for alg 1.
        MockPQVerifier anotherMock = new MockPQVerifier("falcon");
        vm.prank(address(council));
        registry.propose(FALCON, address(anotherMock), none);
        (address next,) = registry.pending(FALCON);
        assertEq(next, address(anotherMock));

        // And there is no side door: Seals and the factory hard-code alg 1 for Falcon.
        assertEq(factory.FALCON(), FALCON);
        assertEq(council.FALCON(), FALCON);
    }

    // ------------------------------------------------------------------ 3. no backup verifier

    function test_registryWithoutBackupVerifier_bricksSealCreation() public {
        uint8[] memory a = new uint8[](1);
        a[0] = FALCON;
        address[] memory vs = new address[](1);
        vs[0] = address(falcon);
        VerifierRegistry.KnownAnswer[] memory ks = new VerifierRegistry.KnownAnswer[](1);
        ks[0] = _kat(falcon);
        VerifierRegistry r = new VerifierRegistry(a, vs, ks); // deploys fine
        SealFactory f = new SealFactory(r);

        bytes32 backupHash = keccak256(aliceBackupPk);
        // Every possible backup algorithm is refused, so nobody can create a Seal.
        for (uint256 alg = 0; alg <= type(uint8).max; ++alg) {
            bytes32 digest = f.createDigest(keccak256(alicePk), uint8(alg), backupHash);
            bytes memory sig = falcon.sign(alicePk, abi.encodePacked(digest));
            vm.expectRevert(SealFactory.BadBackup.selector);
            f.createSeal(alicePk, uint8(alg), backupHash, sig);
        }

        // The intended governor (a Seal) can't exist, so no governor can ever add alg 2 from here.
        assertEq(r.governor(), address(0));
        assertEq(r.verifierOf(SLH), address(0));
        assertEq(r.verifierOf(MLDSA), address(0));
    }

    // ------------------------------------------------------------------ 4. Falcon as "backup"

    function test_falconVerifierUnderBackupAlg_acceptedAsDifferentScheme() public {
        uint8[] memory a = new uint8[](2);
        a[0] = FALCON;
        a[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(falcon);
        vs[1] = address(falcon); // the Falcon adapter, registered again as "SLH-DSA"
        VerifierRegistry.KnownAnswer[] memory ks = new VerifierRegistry.KnownAnswer[](2);
        ks[0] = _kat(falcon);
        ks[1].publicKey = bytes("second falcon known-answer key");
        ks[1].message = bytes("second falcon known-answer message");
        ks[1].signature = falcon.sign(ks[1].publicKey, ks[1].message);
        VerifierRegistry r = new VerifierRegistry(a, vs, ks); // accepted
        SealFactory f = new SealFactory(r);
        assertEq(r.verifierOf(SLH), r.verifierOf(FALCON));

        // Alice's "SLH-DSA backup" is actually a Falcon key.
        bytes memory backupFalconPk = bytes("alice second falcon key, filed as backup");
        bytes32 digest = f.createDigest(keccak256(alicePk), SLH, keccak256(backupFalconPk));
        Seal s = Seal(payable(f.createSeal(alicePk, SLH, keccak256(backupFalconPk), falcon.sign(alicePk, abi.encodePacked(digest)))));
        assertEq(s.backupAlg(), SLH);

        // A Falcon signature from the "backup" starts recovery: no independent backup family.
        bytes32 newKeyHash = keccak256("new key");
        bytes memory recSig = falcon.sign(backupFalconPk, abi.encodePacked(s.recoveryDigest(newKeyHash, 0)));
        s.startRecovery(newKeyHash, backupFalconPk, recSig);
        assertEq(s.pendingKeyHash(), newKeyHash);
    }
}
