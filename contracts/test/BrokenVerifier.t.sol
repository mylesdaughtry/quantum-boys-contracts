// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {FalconVerifier} from "../src/verifiers/FalconVerifier.sol";
import {SlhDsaVerifier} from "../src/verifiers/SlhDsaVerifier.sol";
import {AlwaysTrueVerifier} from "./mocks/MockPQVerifier.sol";

/// What happens when one verifier turns out to accept forgeries. The mock verifiers model that
/// exactly: anyone who knows a public key can sign for it, and public keys are public (every
/// signature reveals one). So in these tests the "forger" just signs with keys that aren't theirs.
///
/// Freezes come from canary proofs, not people: whoever shows a signature a verifier accepts
/// under one of its algorithm's canary keys (which nobody can sign for) freezes it.
///
/// Gate 1 (2026-12-05): a recovery request dies if the backup key's verifier, which approved it, is
/// frozen during the 7-day wait. (Gate 2, a vote from each council key type, went with the council:
/// a canary proof against one algorithm's verifier can't freeze the other's.)
contract BrokenVerifierTest is Base {
    address forger = makeAddr("forger");

    function _registryWith(address falconV, address slhV) internal returns (VerifierRegistry r) {
        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = falconV;
        vs[1] = slhV;
        r = new VerifierRegistry(algs, vs);
    }

    /// The forger asks for Alice's Seal with a forged backup signature, onto a Falcon key of their own.
    function _forgedTakeover(Seal seal) internal returns (bytes memory forgerPk, Seal.Key memory forgerKey) {
        forgerPk = bytes("forger's falcon key");
        forgerKey = _key(address(falcon), forgerPk);
        Seal.Key memory none;
        bytes memory forged = _sign(address(slh), aliceBackupPk, seal.recoveryDigest(forgerKey, none, seal.recoveryId()));
        vm.prank(forger);
        seal.startRecovery(forgerKey, none, aliceBackupPk, forged);
    }

    // ------------------------------------------------------------ gate 1

    /// Someone proves the broken SLH-DSA verifier broken during the wait: the forged request can't finish.
    function test_gate1_freezeDuringTheWait_killsAForgedTakeover() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        (bytes memory forgerPk, Seal.Key memory forgerKey) = _forgedTakeover(seal);

        _freeze(address(slh)); // a canary proof: the same flaw the forger uses works on canary keys
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, address(falcon), forgerPk);
        vm.prank(forger);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.finishRecovery(forgerPk, pop, "", "");

        (address mv, bytes32 mh) = seal.main();
        assertEq(mv, address(falcon));
        assertEq(mh, keccak256(alicePk), "Alice still holds her Seal");
        assertTrue(forgerKey.keyHash != mh);
        // and her main key still works (Falcon was never frozen)
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1))));
        assertEq(boys.ownerOf(1), alice);
    }

    /// Even the forger can be the one who proves it: nothing stops anyone, and they get the bounty.
    function test_gate1_anyoneMayProveIt_evenTheForger() public {
        Seal seal = _aliceSeal();
        (bytes memory forgerPk,) = _forgedTakeover(seal);
        _proveBroken(address(slh), forger);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, address(falcon), forgerPk);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.finishRecovery(forgerPk, pop, "", "");
    }

    /// The cost, stated: an honest recovery that is pending when its backup verifier is frozen dies
    /// too. (A freeze means that verifier can't be told apart from a forger any more.)
    function test_gate1_anHonestPendingRecoveryDiesToo() public {
        Seal seal = _aliceSeal();
        bytes memory newPk = bytes("alice new falcon key");
        Seal.Key memory nm = _key(address(falcon), newPk);
        Seal.Key memory none;
        seal.startRecovery(nm, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, 0)));
        _freeze(address(slh));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, address(falcon), newPk);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.finishRecovery(newPk, pop, "", "");
    }

    // ------------------------------------------------------------ one algorithm can't freeze the other

    /// What a broken SLH-DSA verifier gives a forger is SLH-DSA signatures. A proof against the
    /// real Falcon verifier needs a Falcon signature on a Falcon canary key, so the forger can't
    /// freeze Falcon (and so can't stop holders' main keys from cancelling their takeover).
    function test_brokenSlh_cantFreezeRealFalcon() public {
        FalconVerifier realFalcon = new FalconVerifier();
        VerifierRegistry r = _registryWith(address(realFalcon), address(new AlwaysTrueVerifier()));
        bytes memory junk = new bytes(1064);
        r.commit(r.commitmentFor(address(realFalcon), 0, "m", junk, forger));
        vm.roll(vm.getBlockNumber() + r.PROOF_DELAY());
        vm.expectRevert(VerifierRegistry.NotBroken.selector);
        r.prove(address(realFalcon), 0, "m", junk, forger);
        assertTrue(r.isTrusted(address(realFalcon)));
    }

    /// The mirror case: a broken Falcon verifier can't freeze the real SLH-DSA verifier, so the
    /// backup keys stay usable as the way out.
    function test_brokenFalcon_cantFreezeRealSlh() public {
        SlhDsaVerifier realSlh = new SlhDsaVerifier();
        VerifierRegistry r = _registryWith(address(new AlwaysTrueVerifier()), address(realSlh));
        bytes memory junk = new bytes(7856);
        r.commit(r.commitmentFor(address(realSlh), 0, "m", junk, forger));
        vm.roll(vm.getBlockNumber() + r.PROOF_DELAY());
        vm.expectRevert(VerifierRegistry.NotBroken.selector);
        r.prove(address(realSlh), 0, "m", junk, forger);
        assertTrue(r.isTrusted(address(realSlh)));
    }

    // ------------------------------------------------------------ the attack chain, end to end

    /// SLH-DSA's verifier is broken. Under the old council, the forger could fake both SLH-DSA
    /// members' votes to freeze Falcon, then take over every Seal unless each holder cancelled with
    /// both keys. Now there are no votes to fake, and anyone who sees the flaw used proves the
    /// verifier broken, which kills every takeover it approved.
    function test_brokenSlh_attackChain_fails() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);

        // the forger starts a takeover
        (bytes memory forgerPk,) = _forgedTakeover(seal);
        assertTrue(registry.isTrusted(address(falcon)), "nothing the forger can do touches Falcon");

        // a white hat reproduces the flaw on a canary key and freezes the verifier
        _proveBroken(address(slh), makeAddr("white hat"));
        assertFalse(registry.isTrusted(address(slh)));

        // Alice did nothing, and the takeover still can't finish
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, address(falcon), forgerPk);
        vm.prank(forger);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.finishRecovery(forgerPk, pop, "", "");
        assertEq(boys.ownerOf(1), address(seal));
        assertTrue(boys.isSealed(1), "still sealed: Falcon is trusted");
    }
}
