// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {console2} from "forge-std/Test.sol";
import {Handler, InvariantsBase} from "./Invariants.t.sol";

/// Monte Carlo over the whole system: many random "lives", each a long random sequence of mints,
/// sealing, sales, theft attempts, main-key orders queued and run, alarms and time passing. After
/// each life the five properties of the invariant suite are checked; at the end it prints how much
/// actually happened, so a pass can't be an empty one.
///
/// The invariant suite (Invariants.t.sol) picks actions evenly, so most orders are killed by an
/// alarm or expire before their 3 days are up. Here time passes more often and alarms are rarer,
/// the way real use would look, so many orders do run and the box is tested on both sides.
///
///   forge test --match-contract MonteCarloTest -vv                         (the short default)
///   MC_LIVES=2000 MC_STEPS=500 forge test --match-contract MonteCarloTest -vv   (a million actions)
contract MonteCarloTest is InvariantsBase {
    struct Tally {
        uint256 minted;
        uint256 sealedAtEnd;
        uint256 queued;
        uint256 ran;
        uint256 early;
        uint256 dead;
        uint256 other;
        uint256 attacks;
        uint256 illegalMoves;
        uint256 boxBreaks;
    }

    function test_montecarlo_randomLives() public {
        uint256 lives = vm.envOr("MC_LIVES", uint256(6));
        uint256 steps = vm.envOr("MC_STEPS", uint256(300));
        uint256 seed = vm.envOr("MC_SEED", uint256(20261206));
        Tally memory t;
        // Nothing made in memory below is needed after its step, so the memory is handed back each
        // time; otherwise a million steps run past the test EVM's memory limit.
        uint256 freeMemory;
        assembly {
            freeMemory := mload(0x40)
        }
        for (uint256 life; life < lives; ++life) {
            uint256 snap = vm.snapshotState();
            handler = _newHandler();
            for (uint256 i; i < steps; ++i) {
                _act(uint256(keccak256(abi.encode(seed, life, i))));
                assembly {
                    mstore(0x40, freeMemory)
                }
            }
            _saleMoneyIsExact();
            _feesAreExact();
            _sealedBoysOnlyMoveByTheirSeal();
            _theBoxHolds();
            _sealsStaySealsAndCountersOnlyGrow();
            _supplyAndWalletLimits();

            uint256 minted = boys.totalMinted();
            t.minted += minted;
            for (uint256 id = 1; id <= minted; ++id) {
                if (boys.isSealed(id)) ++t.sealedAtEnd;
            }
            t.queued += handler.ghostOrdersQueued();
            t.ran += handler.ghostOrdersRun();
            t.early += handler.ghostRunsRefusedEarly();
            t.dead += handler.ghostRunsRefusedDead();
            t.other += handler.ghostRunsRefusedOther();
            t.attacks += handler.ghostAttacks();
            t.illegalMoves += handler.ghostIllegalMoves();
            t.boxBreaks += handler.ghostBoxBreaks();
            vm.revertToStateAndDelete(snap);
            assembly {
                mstore(0x40, freeMemory)
            }
        }
        console2.log("MC lives", lives);
        console2.log("MC actions", lives * steps);
        console2.log("MC Boys minted", t.minted);
        console2.log("MC Boys sealed at the end", t.sealedAtEnd);
        console2.log("MC orders queued by a main key", t.queued);
        console2.log("MC orders run after their 3 days", t.ran);
        console2.log("MC runs refused: too early", t.early);
        console2.log("MC runs refused: alarm, lockdown or key change", t.dead);
        console2.log("MC runs refused: expired or gone", t.other);
        console2.log("MC attempts to move a sealed Boy without its Seal", t.attacks);
        console2.log("MC of those that worked (must be 0)", t.illegalMoves);
        console2.log("MC orders that ran when they should not (must be 0)", t.boxBreaks);
        // The run must have exercised both sides of the box.
        if (lives * steps >= 1500) {
            assertGt(t.ran, 0, "no order ever ran: the simulation is not testing the box");
            assertGt(t.early, 0, "no early run was ever tried");
            assertGt(t.attacks, 0, "no attack was ever tried");
        }
    }

    /// One random action. Out of 100: 22 try to run an order, 16 queue one, 14 attack, 12 let
    /// time pass (up to 2 days), 10 mint, 10 seal, 5 + 5 sell, 3 unseal, 2 withdraw, 1 alarm.
    function _act(uint256 r) internal {
        uint256 pick = r % 100;
        uint256 a = uint256(keccak256(abi.encode(r, 1)));
        uint256 b = uint256(keccak256(abi.encode(r, 2)));
        uint256 c = uint256(keccak256(abi.encode(r, 3)));
        if (pick < 22) handler.runOrder(a);
        else if (pick < 38) handler.queueMove(a, b, c);
        else if (pick < 52) handler.attack(a, b);
        else if (pick < 64) handler.warp(a);
        else if (pick < 74) handler.mint(a, b, c);
        else if (pick < 84) handler.sealIt(a, b);
        else if (pick < 89) handler.acceptOffer(a, b, uint96(c));
        else if (pick < 94) handler.listAndBuy(a, b, uint96(c));
        else if (pick < 97) handler.unseal(a, b);
        else if (pick < 99) handler.withdraw();
        else if (c % 2 == 0) handler.lockdown(a);
        else handler.endLockdown(a);
    }
}
