// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "./Base.t.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {PQVerify} from "../src/seal/PQVerify.sol";
import {FalconVerifier} from "../src/verifiers/FalconVerifier.sol";
import {SlhDsaVerifier} from "../src/verifiers/SlhDsaVerifier.sol";
import {
    MockPQVerifier,
    AlwaysTrueVerifier,
    RevertingVerifier,
    OddReturnVerifier,
    GasBurnerVerifier
} from "./mocks/MockPQVerifier.sol";

contract PQVerifyHarness {
    function check(address v, bytes memory pk, bytes32 digest, bytes memory sig) external view returns (bool) {
        return PQVerify.check(v, pk, digest, sig);
    }

    function checkRaw(address v, bytes memory pk, bytes memory message, bytes memory sig) external view returns (bool) {
        return PQVerify.checkRaw(v, pk, message, sig);
    }
}

contract NoReceive {}

/// The registry without a council: anyone lists (30-day wait, moves nobody), and a verifier is
/// frozen only by a canary proof, which anyone may make and which pays that verifier's bounty.
contract RegistryTest is Base {
    address prover = makeAddr("prover");

    function _commitAndRoll(address verifier, uint256 index, bytes memory message, bytes memory sig, address claimant)
        internal
    {
        registry.commit(registry.commitmentFor(verifier, index, message, sig, claimant));
        vm.roll(vm.getBlockNumber() + registry.PROOF_DELAY());
    }

    // ------------------------------------------------------------ setup and listing

    function test_launchVerifiersTrustedAtOnce() public view {
        assertTrue(registry.isTrusted(address(falcon)));
        assertTrue(registry.isTrustedFor(address(falcon), FALCON));
        assertFalse(registry.isTrustedFor(address(falcon), SLH));
        assertTrue(registry.isTrustedFor(address(slh), SLH));
        assertEq(registry.algOf(address(slh)), SLH);
        assertTrue(registry.entry(address(falcon)).launch);
        assertEq(registry.entry(address(falcon)).codehash, address(falcon).codehash);
    }

    function test_constructor_rejectsBadInput() public {
        uint8[] memory algs = new uint8[](1);
        address[] memory vs = new address[](1);
        algs[0] = FALCON;
        vs[0] = address(falcon);

        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        new VerifierRegistry(algs, new address[](0));
        algs[0] = 0;
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector);
        new VerifierRegistry(algs, vs);
        algs[0] = 3; // no canary keys for an algorithm the registry doesn't know
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector);
        new VerifierRegistry(algs, vs);
        algs[0] = FALCON;
        vs[0] = makeAddr("no code");
        vm.expectRevert(VerifierRegistry.BadVerifier.selector);
        new VerifierRegistry(algs, vs);

        uint8[] memory two = new uint8[](2);
        address[] memory dup = new address[](2);
        (two[0], two[1]) = (FALCON, SLH);
        (dup[0], dup[1]) = (address(falcon), address(falcon));
        vm.expectRevert(VerifierRegistry.AlreadyListed.selector);
        new VerifierRegistry(two, dup);
    }

    function test_anyoneLists_afterA30DayWait_andOnlyOnce() public {
        MockPQVerifier v = new MockPQVerifier("new");
        vm.prank(makeAddr("anyone"));
        registry.list(address(v), FALCON);
        assertEq(registry.entry(address(v)).activeAt, vm.getBlockTimestamp() + 30 days);
        assertFalse(registry.entry(address(v)).launch);
        assertFalse(registry.isTrusted(address(v)));
        vm.warp(vm.getBlockTimestamp() + 30 days - 1);
        assertFalse(registry.isTrusted(address(v)));
        vm.warp(vm.getBlockTimestamp() + 1);
        assertTrue(registry.isTrusted(address(v)));

        vm.expectRevert(VerifierRegistry.AlreadyListed.selector);
        registry.list(address(v), SLH);
        address x = address(new MockPQVerifier("x"));
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector);
        registry.list(x, 3);
    }

    /// An EIP-7702 delegated account can't be listed: its ECDSA key could change its code.
    function test_refuses7702Accounts() public {
        address eoa = makeAddr("delegated eoa");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(falcon)));
        assertFalse(registry.isPlainContract(eoa));
        assertTrue(registry.isPlainContract(address(falcon)));
        vm.expectRevert(VerifierRegistry.BadVerifier.selector);
        registry.list(eoa, FALCON);
    }

    /// The registry pins the code it listed.
    function test_codeChangeLosesTrust() public {
        assertTrue(registry.isTrusted(address(falcon)));
        vm.etch(address(falcon), address(new AlwaysTrueVerifier()).code);
        assertFalse(registry.isTrusted(address(falcon)));
    }

    // ------------------------------------------------------------ canary keys

    function test_canaryKeys_fixedFormatsAndAllDifferent() public view {
        bytes memory s0 = registry.canaryKey(SLH, 0);
        assertEq(s0.length, 32);
        assertEq(keccak256(s0), keccak256(registry.canaryKey(SLH, 0)), "deterministic");
        assertTrue(keccak256(s0) != keccak256(registry.canaryKey(SLH, 1)));

        bytes memory f0 = registry.canaryKey(FALCON, 0);
        bytes memory f1 = registry.canaryKey(FALCON, 1);
        assertEq(f0.length, 1024);
        assertTrue(keccak256(f0) != keccak256(f1));
        // every coefficient is < q (so the real verifier takes it as a well-formed key), and they spread
        uint256 q = 12289;
        uint256 low;
        uint256 high;
        for (uint256 i; i < 512; ++i) {
            uint256 c = (uint256(uint8(f0[2 * i])) << 8) | uint8(f0[2 * i + 1]);
            assertLt(c, q);
            if (c < q / 2) ++low;
            else ++high;
        }
        assertGt(low, 200);
        assertGt(high, 200);
    }

    function test_canaryKey_unknownAlgorithm() public {
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector);
        registry.canaryKey(3, 0);
    }

    /// The real verifiers take canary keys and refuse what an honest signer can make for them:
    /// nothing. (A real signature by a real key is checked against the canary key, and fails.)
    function test_realVerifiers_refuseEverythingOnCanaryKeys() public {
        FalconVerifier f = new FalconVerifier();
        SlhDsaVerifier s = new SlhDsaVerifier();
        bytes memory fk = registry.canaryKey(FALCON, 0);
        bytes memory sk = registry.canaryKey(SLH, 0);
        assertFalse(f.verify(fk, "m", new bytes(1064)));
        assertFalse(s.verify(sk, "m", new bytes(7856)));
    }

    // ------------------------------------------------------------ proofs

    function test_prove_freezesAtOnceAndForGood() public {
        bytes memory sig = _canarySig(address(falcon), 0, "m");
        _commitAndRoll(address(falcon), 0, "m", sig, prover);
        vm.prank(makeAddr("anyone submits it"));
        registry.prove(address(falcon), 0, "m", sig, prover);
        assertFalse(registry.isTrusted(address(falcon)));
        assertTrue(registry.entry(address(falcon)).frozen);
        vm.warp(vm.getBlockTimestamp() + 3650 days);
        assertFalse(registry.isTrusted(address(falcon)));
        // there is no unfreeze, and a second proof is refused
        bytes memory sig2 = _canarySig(address(falcon), 1, "m");
        _commitAndRoll(address(falcon), 1, "m", sig2, prover);
        vm.expectRevert(VerifierRegistry.Frozen.selector);
        registry.prove(address(falcon), 1, "m", sig2, prover);
        assertTrue(registry.isTrusted(address(slh)), "only the verifier proved broken is frozen");
    }

    function test_prove_needsAnEarlierCommitment() public {
        bytes memory sig = _canarySig(address(falcon), 0, "m");
        vm.expectRevert(VerifierRegistry.NoCommitment.selector);
        registry.prove(address(falcon), 0, "m", sig, prover);
        registry.commit(registry.commitmentFor(address(falcon), 0, "m", sig, prover));
        vm.expectRevert(VerifierRegistry.TooSoon.selector); // same block
        registry.prove(address(falcon), 0, "m", sig, prover);
        vm.roll(vm.getBlockNumber() + registry.PROOF_DELAY() - 1);
        vm.expectRevert(VerifierRegistry.TooSoon.selector); // one block short
        registry.prove(address(falcon), 0, "m", sig, prover);
        vm.roll(vm.getBlockNumber() + 1);
        registry.prove(address(falcon), 0, "m", sig, prover);
    }

    /// A proof seen in the mempool can't be re-sent for someone else: the commitment names the
    /// claimant, and a fresh commitment would land a block too late.
    function test_prove_cantBeStolenFromTheMempool() public {
        bytes memory sig = _canarySig(address(falcon), 0, "m");
        _commitAndRoll(address(falcon), 0, "m", sig, prover);
        address copier = makeAddr("copier");
        vm.prank(copier);
        vm.expectRevert(VerifierRegistry.NoCommitment.selector);
        registry.prove(address(falcon), 0, "m", sig, copier);
        registry.commit(registry.commitmentFor(address(falcon), 0, "m", sig, copier));
        vm.expectRevert(VerifierRegistry.TooSoon.selector);
        registry.prove(address(falcon), 0, "m", sig, copier);
        registry.prove(address(falcon), 0, "m", sig, prover);
    }

    /// Audit run 2, QB-14: a copier who sees the honest reveal and holds it back for a few blocks
    /// still can't prove first. Their own commitment must wait PROOF_DELAY blocks, and the honest
    /// reveal lands well inside that.
    function test_prove_aDelayedHonestRevealStillWins() public {
        bytes memory sig = _canarySig(address(falcon), 0, "m");
        _commitAndRoll(address(falcon), 0, "m", sig, prover); // the honest reveal is now in the mempool
        address copier = makeAddr("copier");
        registry.commit(registry.commitmentFor(address(falcon), 0, "m", sig, copier));
        vm.roll(vm.getBlockNumber() + 5); // the honest reveal is kept out of 5 blocks
        vm.expectRevert(VerifierRegistry.TooSoon.selector);
        registry.prove(address(falcon), 0, "m", sig, copier);
        registry.prove(address(falcon), 0, "m", sig, prover);
        assertEq(registry.owed(copier), 0);
    }

    /// Only a canary key counts: a signature on any other key (say, a holder's) proves nothing,
    /// and neither does a wrong signature.
    function test_prove_onlyACanarySignatureCounts() public {
        bytes memory onAlicesKey = falcon.sign(alicePk, "m");
        _commitAndRoll(address(falcon), 0, "m", onAlicesKey, prover);
        vm.expectRevert(VerifierRegistry.NotBroken.selector);
        registry.prove(address(falcon), 0, "m", onAlicesKey, prover);

        bytes memory otherIndex = _canarySig(address(falcon), 1, "m");
        _commitAndRoll(address(falcon), 0, "m", otherIndex, prover);
        vm.expectRevert(VerifierRegistry.NotBroken.selector);
        registry.prove(address(falcon), 0, "m", otherIndex, prover);

        bytes memory otherAlg = _canarySig(address(slh), 0, "m"); // SLH-DSA canary signature on Falcon
        _commitAndRoll(address(falcon), 0, "m", otherAlg, prover);
        vm.expectRevert(VerifierRegistry.NotBroken.selector);
        registry.prove(address(falcon), 0, "m", otherAlg, prover);
        assertTrue(registry.isTrusted(address(falcon)));
    }

    /// Any canary index and any message count, so a flaw that only shows on some keys or some
    /// messages can still be proved.
    /// forge-config: default.fuzz.runs = 64
    function testFuzz_prove_anyIndexAnyMessage(uint256 index, bytes calldata message) public {
        bytes memory sig = _canarySig(address(slh), index, message);
        _commitAndRoll(address(slh), index, message, sig, prover);
        registry.prove(address(slh), index, message, sig, prover);
        assertFalse(registry.isTrusted(address(slh)));
    }

    /// A proof during a listing's 30-day wait kills it before anyone can use it.
    function test_prove_killsAListingDuringItsWait() public {
        AlwaysTrueVerifier bad = new AlwaysTrueVerifier();
        registry.list(address(bad), FALCON);
        _proveBroken(address(bad), prover);
        vm.warp(vm.getBlockTimestamp() + 31 days);
        assertFalse(registry.isTrusted(address(bad)));
    }

    function test_prove_unlistedReverts() public {
        address v = address(new MockPQVerifier("never listed"));
        bytes memory sig = hex"00";
        _commitAndRoll(v, 0, "m", sig, prover);
        vm.expectRevert(VerifierRegistry.NotListed.selector);
        registry.prove(v, 0, "m", sig, prover);
    }

    // ------------------------------------------------------------ bounties

    function test_bounty_paidToTheProver() public {
        vm.deal(alice, 10 ether);
        vm.prank(alice);
        registry.fund{value: 2 ether}(address(falcon));
        vm.prank(alice);
        registry.fund{value: 1 ether}(address(slh));
        assertEq(registry.bountyOf(address(falcon)), 2 ether);

        _proveBroken(address(falcon), prover);
        assertEq(registry.owed(prover), 2 ether);
        assertEq(registry.bountyOf(address(falcon)), 0);
        assertEq(registry.bountyOf(address(slh)), 1 ether, "the other verifier's bounty is untouched");
        vm.prank(prover);
        registry.claim();
        assertEq(prover.balance, 2 ether);
        vm.prank(prover);
        vm.expectRevert(VerifierRegistry.NothingOwed.selector);
        registry.claim();

        // a frozen verifier's bounty can't be funded again (nothing could pay it out)
        vm.prank(alice);
        vm.expectRevert(VerifierRegistry.Frozen.selector);
        registry.fund{value: 1}(address(falcon));
        vm.expectRevert(VerifierRegistry.NotListed.selector);
        registry.fund{value: 1}(makeAddr("not a verifier"));
    }

    /// Listing a fake verifier and "breaking" it pays only what was put on that fake verifier.
    function test_bounty_aFakeVerifierCantDrainTheRealBounties() public {
        vm.deal(alice, 5 ether);
        vm.prank(alice);
        registry.fund{value: 5 ether}(address(falcon));
        address scammer = makeAddr("scammer");
        AlwaysTrueVerifier fake = new AlwaysTrueVerifier();
        vm.prank(scammer);
        registry.list(address(fake), FALCON);
        _proveBroken(address(fake), scammer);
        assertEq(registry.owed(scammer), 0);
        assertEq(registry.bountyOf(address(falcon)), 5 ether);
        assertEq(address(registry).balance, 5 ether);
    }

    /// A claimant that can't take ETH can't block the freeze; its bounty just waits for it.
    function test_bounty_aClaimantThatRefusesETH_doesntBlockTheFreeze() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        registry.fund{value: 1 ether}(address(falcon));
        address nr = address(new NoReceive());
        _proveBroken(address(falcon), nr);
        assertFalse(registry.isTrusted(address(falcon)));
        assertEq(registry.owed(nr), 1 ether);
        vm.prank(nr);
        vm.expectRevert(VerifierRegistry.PayFailed.selector);
        registry.claim();
    }

    // ------------------------------------------------------------ fail-closed checks

    function test_pqverify_failsClosed() public {
        PQVerifyHarness h = new PQVerifyHarness();
        bytes32 d = keccak256("d");
        bytes memory pk = bytes("pk");
        assertTrue(h.check(address(falcon), pk, d, _sign(address(falcon), pk, d)));
        assertFalse(h.check(address(new RevertingVerifier()), pk, d, ""));
        assertFalse(h.check(address(new OddReturnVerifier(0)), pk, d, ""), "64 bytes of return data");
        assertFalse(h.check(address(new OddReturnVerifier(1)), pk, d, ""), "return value 2");
        assertFalse(h.check(address(new OddReturnVerifier(2)), pk, d, ""), "empty return data");
        assertFalse(h.check(makeAddr("no code"), pk, d, ""));
        assertFalse(h.check{gas: 2_000_000}(address(new GasBurnerVerifier()), pk, d, ""));
        // a bare (unprefixed) signature over the digest is not valid
        assertFalse(h.check(address(falcon), pk, d, falcon.sign(pk, abi.encodePacked(d))));
        // the raw check takes the message as given, and fails closed the same way
        assertTrue(h.checkRaw(address(falcon), pk, "raw", falcon.sign(pk, "raw")));
        assertFalse(h.checkRaw(address(new RevertingVerifier()), pk, "raw", ""));
        assertFalse(h.checkRaw(address(new OddReturnVerifier(1)), pk, "raw", ""));
    }
}
