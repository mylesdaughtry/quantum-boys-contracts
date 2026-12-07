// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";

/// Mutant C05 of the canary: the real contract, plus a claim path whose commitment leaves out
/// `key`. revealC05 is reveal() copied line for line; only the commitment it looks up differs:
///     real: keccak256(abi.encode(block.chainid, address(this), rung, key, claimant))
///     C05:  keccak256(abi.encode(block.chainid, address(this), rung, claimant))
/// It adds no storage, so its runtime code can be etched over the real canary's address and it
/// keeps the canary's state (rung points, shares, bounties) and the real payout().
contract CanaryC05 is QuantumBoysCanary {
    constructor(uint256[2][4] memory points, uint16[4] memory shares) QuantumBoysCanary(points, shares) {}

    function commitmentForC05(uint256 rung, uint256, /* key, dropped */ address claimant)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), rung, claimant));
    }

    function revealC05(uint256 rung, uint256 key, address claimant) external {
        _checkRung(rung);
        if (claimant == address(0)) revert ZeroClaimant();
        uint256 committedAt = commitBlock[commitmentForC05(rung, key, claimant)];
        if (committedAt == 0) revert NoCommit();
        if (committedAt >= block.number) revert RevealTooEarly();
        if (!isKey(rung, key)) revert WrongKey();

        Rung storage r = _rungs[rung];
        if (!r.fallen) {
            r.fallen = true;
            r.fellAt = uint64(block.timestamp);
            r.key = key;
            r.claimant = claimant;
            r.claimBlock = uint64(committedAt);
            emit RungFell(rung, claimant, key);
        } else {
            if (block.timestamp >= uint256(r.fellAt) + CONTEST_PERIOD) revert ContestOver();
            if (committedAt >= r.claimBlock) revert NotEarlier();
            emit ClaimReplaced(rung, r.claimant, claimant);
            r.claimant = claimant;
            r.claimBlock = uint64(committedAt);
        }
    }
}

/// PoC: canary-commitment-key-unpinned
///
/// Claim: nothing in the test suites pins `key` inside the canary's commitment. If a future edit
/// dropped it (mutant C05), every existing test would still pass, and anyone who committed on
/// deploy day, without knowing any key, could take every rung's bounty from the honest solver.
///
/// The tests below show, against the C05 claim path on the real canary state:
///   1. the checks the current canary suite makes on reveal() all give the same answers, so the
///      suite cannot tell C05 from the real code;
///   2. a key-less deploy-day commit steals all four bounties (the whole 1 ETH sale share);
/// and, against the real reveal(), that the same attack fails with NoCommit, which is the
/// assertion missing from the suite.
contract CanaryCommitmentKeyUnpinnedPoC is Base {
    address honest = makeAddr("honest solver");
    address attacker = makeAddr("deploy-day pre-committer");
    CanaryC05 c05; // the real canary's address, running C05 code

    function setUp() public override {
        super.setUp();
        // Same test points and shares as the real canary, so the immutable rung4Address matches.
        uint256[2][4] memory points;
        for (uint256 rung = 1; rung <= 4; ++rung) {
            QuantumBoysCanary.Rung memory r = canary.rungInfo(rung);
            points[rung - 1] = [r.x, r.y];
        }
        CanaryC05 mutant = new CanaryC05(points, [uint16(4000), 3500, 2000, 500]);
        assertEq(mutant.rung4Address(), canary.rung4Address());
        vm.etch(address(canary), address(mutant).code);
        c05 = CanaryC05(payable(address(canary)));
    }

    function _roll(uint256 n) internal {
        vm.roll(vm.getBlockNumber() + n);
    }

    // ------------------------------------------------------------ 1. the suite can't see C05

    /// Mirrors test_reveal_sameBlockAsCommitReverts, test_reveal_withoutCommitReverts,
    /// test_reveal_wrongKeyReverts, test_reveal_commitBindsClaimant, test_reveal_rejectsZeroClaimant,
    /// test_copycat_cannotTakeClaim and test_delayedHonestReveal_winsContest on the C05 path.
    function test_C05_passesEveryCheckTheSuiteMakes() public {
        address copycat = makeAddr("copycat");

        // same block as the commit
        c05.commit(c05.commitmentForC05(1, canaryKey[1], honest));
        vm.expectRevert(QuantumBoysCanary.RevealTooEarly.selector);
        c05.revealC05(1, canaryKey[1], honest);

        // no commit
        vm.expectRevert(QuantumBoysCanary.NoCommit.selector);
        c05.revealC05(2, canaryKey[2], honest);

        // zero claimant
        vm.expectRevert(QuantumBoysCanary.ZeroClaimant.selector);
        c05.revealC05(2, canaryKey[2], address(0));

        // wrong key: still caught, but by isKey, not by the commitment
        for (uint256 rung = 1; rung <= 4; ++rung) {
            c05.commit(c05.commitmentForC05(rung, canaryKey[rung] + 1, honest));
        }
        _roll(1);
        for (uint256 rung = 1; rung <= 4; ++rung) {
            vm.expectRevert(QuantumBoysCanary.WrongKey.selector);
            c05.revealC05(rung, canaryKey[rung] + 1, honest);
        }

        // the commit binds the claimant
        vm.expectRevert(QuantumBoysCanary.NoCommit.selector);
        c05.revealC05(1, canaryKey[1], copycat);

        // a copycat who commits after the reveal can't take the claim
        c05.revealC05(1, canaryKey[1], honest);
        c05.commit(c05.commitmentForC05(1, canaryKey[1], copycat));
        _roll(1);
        vm.expectRevert(QuantumBoysCanary.NotEarlier.selector);
        c05.revealC05(1, canaryKey[1], copycat);
        assertEq(c05.rungInfo(1).claimant, honest);

        // a held-back honest reveal still wins the contest
        c05.commit(c05.commitmentForC05(3, canaryKey[3], honest));
        _roll(1);
        c05.commit(c05.commitmentForC05(3, canaryKey[3], copycat));
        _roll(1);
        c05.revealC05(3, canaryKey[3], copycat);
        vm.warp(vm.getBlockTimestamp() + 6 days);
        c05.revealC05(3, canaryKey[3], honest);
        assertEq(c05.rungInfo(3).claimant, honest);
    }

    // ------------------------------------------------------------ 2. impact under C05

    /// Deploy day: the attacker commits for every rung without knowing any key. Years later an
    /// honest solver breaks each rung; the attacker copies the key out of the reveal, replaces
    /// the claimant inside the contest period and is paid the whole bounty.
    function test_C05_keylessPrecommitStealsEveryBounty() public {
        for (uint256 rung = 1; rung <= 4; ++rung) {
            c05.commit(c05.commitmentForC05(rung, 0, attacker)); // no key needed
        }
        uint256 attackerCommitBlock = vm.getBlockNumber();

        _sellOut();
        boys.fundCanary(); // exactly 1 ETH, split 40/35/20/5
        assertEq(address(canary).balance, 1 ether);

        _roll(10_000_000); // years later
        vm.warp(vm.getBlockTimestamp() + 4 * 365 days);

        uint256 before = attacker.balance;
        for (uint256 rung = 1; rung <= 4; ++rung) {
            c05.commit(c05.commitmentForC05(rung, canaryKey[rung], honest));
            _roll(1);
            c05.revealC05(rung, canaryKey[rung], honest);
            assertEq(c05.rungInfo(rung).claimant, honest);

            // key is public now; the attacker's commit is millions of blocks older
            c05.revealC05(rung, canaryKey[rung], attacker);
            assertEq(c05.rungInfo(rung).claimant, attacker);
            assertEq(c05.rungInfo(rung).claimBlock, attackerCommitBlock);
        }

        vm.warp(vm.getBlockTimestamp() + c05.CONTEST_PERIOD());
        for (uint256 rung = 1; rung <= 4; ++rung) {
            c05.payout(rung);
        }
        assertEq(attacker.balance - before, 1 ether, "attacker took the whole canary share");
        assertEq(honest.balance, 0, "the solver who broke every rung got nothing");
    }

    // ------------------------------------------------------------ 3. the missing assertion

    /// The same attack against the real reveal(): the deploy-day commit binds a key guess, so it
    /// can't be used with the real key. This is the test the canary suite lacks (it kills C05).
    function test_realReveal_keylessPrecommitFails() public {
        canary.commit(canary.commitmentFor(2, 0, attacker)); // best key-less guess
        _roll(1);
        canary.commit(canary.commitmentFor(2, canaryKey[2], honest));
        _roll(1);
        canary.reveal(2, canaryKey[2], honest);
        vm.expectRevert(QuantumBoysCanary.NoCommit.selector);
        canary.reveal(2, canaryKey[2], attacker);
        assertEq(canary.rungInfo(2).claimant, honest);
    }
}
