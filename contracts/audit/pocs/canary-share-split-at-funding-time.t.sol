// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";

/// PoC: canary-share-split-at-funding-time
///
/// mint() only books `canaryOwed`; the ETH reaches the canary when someone later calls
/// withdraw() or fundCanary(). The canary's receive() splits it over the rungs standing at
/// THAT moment, and if every rung has fallen by then, _fundCanary() takes the CanaryClosed
/// branch and the whole owed amount stays for the treasury. So a reveal that lands before the
/// sweep changes who gets money owed for Boys sold while the rung still stood.
///
/// The first two tests assert the bad outcome (they pass while the problem exists). The last
/// one is the control: same state, sweep first, and the money goes where the docs say.
contract CanaryShareSplitAtFundingTimePoC is Base {
    /// All 512 Boys are sold while all four rungs stand (README prize table: 0.40/0.35/0.20/0.05).
    /// Rung 1's key is revealed before anyone sweeps: rung 1 gets nothing from the sale and its
    /// 0.40 ETH is spread over rungs 2-4.
    function test_poc_rung1RevealBeforeSweep_losesItsSaleShare() public {
        _sellOut();
        assertEq(canary.fallenMask(), 0, "every Boy was sold while the whole ladder stood");
        assertEq(boys.canaryOwed(), 1 ether, "1 ETH owed to the canary, not yet sent");

        _breakRung(1); // reveal lands before any withdraw()/fundCanary()
        vm.prank(bob);
        boys.withdraw();

        assertEq(address(canary).balance, 1 ether, "canary still gets 1 ETH in total");
        assertEq(canary.rungInfo(1).bounty, 0, "rung 1 claimant gets 0 instead of 0.40 ETH");
        assertEq(canary.rungInfo(2).bounty, uint256(1 ether) * 3500 / 6000 + 1, "rung 2: 0.5833 ETH instead of 0.35");
        assertEq(canary.rungInfo(3).bounty, uint256(1 ether) * 2000 / 6000, "rung 3: 0.3333 ETH instead of 0.20");
        assertEq(canary.rungInfo(4).bounty, uint256(1 ether) * 500 / 6000, "rung 4: 0.0833 ETH instead of 0.05");
    }

    /// Rungs 1-3 fell before the sale, so every Boy's canary cut was owed to rung 4 alone.
    /// Rung 4 is revealed before anyone sweeps: the next withdraw() sees fallenMask == 0xF,
    /// takes the CanaryClosed branch, and the treasury receives all 7.68 ETH.
    function test_poc_lastRungRevealBeforeSweep_treasuryTakesCanaryShare() public {
        _breakRung(1);
        _breakRung(2);
        _breakRung(3);
        assertEq(canary.fallenMask(), 0x7, "rung 4 still standing");

        _sellOut(); // all 512 Boys sold while rung 4 stood
        assertEq(boys.canaryOwed(), 1 ether, "1 ETH owed, all of it for rung 4");

        _breakRung(4); // the rung-4 reveal is ordered before any withdraw()/fundCanary()
        vm.prank(bob);
        boys.withdraw();

        assertEq(treasury.balance, 7.68 ether, "treasury took the canary's 1 ETH as well");
        assertEq(address(canary).balance, 0, "canary received nothing from the sale");
        assertEq(canary.rungInfo(4).bounty, 0, "rung 4 claimant gets 0 instead of 1 ETH");
    }

    /// Control: identical state, but the sweep lands first. Only transaction order differs.
    function test_control_sweepFirst_moneyGoesWhereDocumented() public {
        _breakRung(1);
        _breakRung(2);
        _breakRung(3);
        _sellOut();

        boys.fundCanary(); // a careful claimant sweeps before revealing
        _breakRung(4);
        boys.withdraw();

        assertEq(treasury.balance, 6.68 ether, "treasury gets only its 6.68 ETH");
        assertEq(canary.rungInfo(4).bounty, 1 ether, "rung 4 claimant gets the full 1 ETH");
    }
}
