// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {QuantumBoysCanary} from "../src/QuantumBoysCanary.sol";
import {Vectors} from "./Vectors.sol";

contract CanaryMutationKillers is Test {
    QuantumBoysCanary canary;
    uint256[2][4] points;
    uint256[5] secret;
    uint16[4] shares = [uint16(4000), 3500, 2000, 500];
    address honest = makeAddr("honest");
    address attacker = makeAddr("attacker");

    function setUp() public {
        Vectors.Vector[] memory v = Vectors.all();
        for (uint256 i; i < v.length; ++i) {
            if (secret[v[i].rung] == 0) {
                secret[v[i].rung] = v[i].key;
                points[v[i].rung - 1] = [v[i].x, v[i].y];
            }
        }
        canary = new QuantumBoysCanary(points, shares);
        vm.roll(100);
        vm.warp(1_800_000_000);
    }

    /// kills C05 (key dropped from the commitment): a commit made before anyone knew the key
    /// must not let its owner claim with a key copied from a later reveal.
    function test_kill_commitmentBindsKey() public {
        canary.commit(canary.commitmentFor(2, 1, attacker)); // block 100, a guess
        vm.roll(101);
        canary.commit(canary.commitmentFor(2, secret[2], honest));
        vm.roll(102);
        canary.reveal(2, secret[2], honest); // key is public now
        vm.expectRevert(QuantumBoysCanary.NoCommit.selector);
        canary.reveal(2, secret[2], attacker);
        assertEq(canary.rungInfo(2).claimant, honest);
    }

    /// kills C15 (a commit from the same block replaces the claim)
    function test_kill_tieDoesNotReplace() public {
        canary.commit(canary.commitmentFor(1, secret[1], honest));
        canary.commit(canary.commitmentFor(1, secret[1], attacker)); // same block
        vm.roll(101);
        canary.reveal(1, secret[1], honest);
        vm.expectRevert(QuantumBoysCanary.NotEarlier.selector);
        canary.reveal(1, secret[1], attacker);
    }

    /// kills C23 (bounty not zeroed after payout)
    function test_kill_payoutZeroesBounty() public {
        canary.deposit{value: 1 ether}(1);
        canary.commit(canary.commitmentFor(1, secret[1], honest));
        vm.roll(101);
        canary.reveal(1, secret[1], honest);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        canary.payout(1);
        assertEq(canary.rungInfo(1).bounty, 0);
    }

    /// kills C02 / C03 (commitment not bound to chain / deployment): spec-level check
    function test_kill_commitmentIsDomainSeparated() public {
        QuantumBoysCanary other = new QuantumBoysCanary(points, shares);
        assertTrue(canary.commitmentFor(1, secret[1], honest) != other.commitmentFor(1, secret[1], honest));
        bytes32 here = canary.commitmentFor(1, secret[1], honest);
        vm.chainId(block.chainid + 1);
        assertTrue(canary.commitmentFor(1, secret[1], honest) != here);
    }

    /// kills C02-C06: the commitment formula a claimant computes off-chain
    function test_kill_golden_commitment() public view {
        assertEq(
            canary.commitmentFor(3, 42, honest),
            keccak256(abi.encode(block.chainid, address(canary), uint256(3), uint256(42), honest))
        );
    }

    /// kills C18: after an earlier commit replaces the claim, the recorded commit block must
    /// move too, or a third claimant whose commit sits in between can take the bounty.
    function test_kill_replacementUpdatesClaimBlock() public {
        address middle = makeAddr("middle");
        canary.commit(canary.commitmentFor(3, secret[3], honest)); // block 100
        vm.roll(101);
        canary.commit(canary.commitmentFor(3, secret[3], middle)); // block 101
        vm.roll(102);
        canary.commit(canary.commitmentFor(3, secret[3], attacker)); // block 102
        vm.roll(103);
        canary.reveal(3, secret[3], attacker);
        canary.reveal(3, secret[3], honest); // earliest commit takes over
        assertEq(canary.rungInfo(3).claimBlock, 100);
        vm.expectRevert(QuantumBoysCanary.NotEarlier.selector);
        canary.reveal(3, secret[3], middle);
        assertEq(canary.rungInfo(3).claimant, honest);
    }
}
