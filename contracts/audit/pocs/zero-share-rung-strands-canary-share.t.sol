// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {Vectors} from "canary-test/Vectors.sol";

/// PoC: zero-share-rung-strands-canary-share
///
/// The canary accepts a rung with shareBps == 0 (only the sum is checked). Its receive()
/// refuses plain ETH (NothingStanding) as soon as every rung with a non-zero share has
/// fallen, but the Boys treat a refusal as "canary closed" only when fallenMask() == 0xF.
/// With shares [5000, 5000, 0, 0], once rungs 1 and 2 fall the canary refuses every payment
/// while the mask is 0x3, so the canary's cut stays reserved in the Boy contract.
///
/// This test PASSES while the problem exists (it asserts the stranded outcome).
contract ZeroShareRungStrandsCanaryShare is Base {
    QuantumBoysCanary zcanary;
    QuantumBoys zboys;

    function setUp() public override {
        super.setUp();

        uint256[2][4] memory points;
        bool[5] memory seen;
        Vectors.Vector[] memory v = Vectors.all();
        for (uint256 i; i < v.length; ++i) {
            if (!seen[v[i].rung]) {
                seen[v[i].rung] = true;
                points[v[i].rung - 1] = [v[i].x, v[i].y];
            }
        }
        // Sum is 10,000, so the canary constructor accepts it although rungs 3 and 4 get 0.
        zcanary = new QuantumBoysCanary(points, [uint16(5000), 5000, 0, 0]);
        zboys = new QuantumBoys(factory, address(zcanary), renderer, treasury, mintStart);
    }

    function _breakZ(uint256 rung) internal {
        address claimant = makeAddr("quantum attacker");
        zcanary.commit(zcanary.commitmentFor(rung, canaryKey[rung], claimant));
        vm.roll(vm.getBlockNumber() + 1);
        zcanary.reveal(rung, canaryKey[rung], claimant);
    }

    function test_poc_zeroShareRung_strandsCanaryShareInBoys() public {
        // The only funded rungs fall.
        _breakZ(1);
        _breakZ(2);
        assertEq(zcanary.fallenMask(), 0x3, "rungs 3 and 4 still standing");

        // Ten Boys are sold.
        vm.warp(mintStart);
        vm.prank(alice);
        zboys.mint{value: zboys.PRICE() * 10}(alice, 10);
        uint256 owed = 10 * zboys.CANARY_CUT();
        assertEq(zboys.canaryOwed(), owed);

        // The canary refuses plain ETH: nothing it considers "standing" has a share.
        vm.deal(address(this), 1 ether);
        vm.expectRevert(QuantumBoysCanary.NothingStanding.selector);
        (bool okDirect,) = address(zcanary).call{value: 1 wei}("");
        okDirect; // expectRevert makes the low-level call's revert the asserted outcome

        // fundCanary reverts: the Boys do not treat 0x3 as "closed".
        vm.expectRevert(QuantumBoys.CanaryRefused.selector);
        zboys.fundCanary();

        // withdraw pays the treasury but leaves the canary's share stuck in the Boy contract.
        uint256 treasuryBefore = treasury.balance;
        zboys.withdraw();
        assertEq(treasury.balance - treasuryBefore, 10 * zboys.PRICE() - owed, "treasury got the rest");
        assertEq(address(zboys).balance, owed, "canary share stranded in Boys");
        assertEq(zboys.canaryOwed(), owed, "still reserved");
        assertEq(address(zcanary).balance, 0, "canary got nothing");

        // It stays stuck: time passes, more sales, still refused.
        vm.warp(vm.getBlockTimestamp() + 365 days);
        vm.prank(alice);
        zboys.mint{value: zboys.PRICE() * 10}(alice, 10);
        vm.expectRevert(QuantumBoys.CanaryRefused.selector);
        zboys.fundCanary();
        zboys.withdraw();
        assertEq(address(zboys).balance, 2 * owed, "stranded share keeps growing");

        // Only when the zero-share rungs ALSO fall does the money move (to the treasury).
        _breakZ(3);
        _breakZ(4);
        assertEq(zcanary.fallenMask(), 0xF);
        zboys.fundCanary();
        assertEq(address(zboys).balance, 2 * owed, "closed: reserve released, now withdrawable");
        assertEq(zboys.canaryOwed(), 0);
    }

    /// Sellout version: the full 1 ETH canary share is stranded.
    function test_poc_zeroShareRung_sellout_strandsOneEth() public {
        _breakZ(1);
        _breakZ(2);
        vm.warp(mintStart);
        uint256 left = zboys.MAX_SUPPLY();
        while (left > 0) {
            uint256 n = left > 10 ? 10 : left;
            vm.deal(alice, 100 ether);
            vm.prank(alice);
            zboys.mint{value: zboys.PRICE() * n}(alice, n);
            left -= n;
        }
        vm.expectRevert(QuantumBoys.CanaryRefused.selector);
        zboys.fundCanary();
        zboys.withdraw();
        assertEq(address(zboys).balance, 1 ether, "1 ETH stranded in Boys");
        assertEq(zboys.canaryOwed(), 1 ether);
    }
}
