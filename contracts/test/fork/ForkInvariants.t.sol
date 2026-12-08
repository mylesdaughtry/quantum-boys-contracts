// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {console2} from "forge-std/Test.sol";
import {InvariantsBase, Handler} from "../invariants/Invariants.t.sol";
import {MonteCarloTest} from "../invariants/MonteCarlo.t.sol";

/// Red-team fork harness.
///
/// Runs the existing invariant / Monte Carlo handlers against a *forked mainnet* state instead of
/// Foundry's bare 31337 chain, so the random lives play out under real mainnet conditions:
///   - block.chainid == 1 (every Seal digest binds the chain id, so the whole signing path now
///     runs with the mainnet id, not 31337),
///   - the forked block's real base fee,
///   - real contracts (WETH, marketplaces, …) present at their mainnet addresses, which the
///     royalty tests in ForkRoyalty.t.sol exercise.
///
/// The fork URL defaults to a public node; override with QB_FORK_RPC. The block is pinned with
/// QB_FORK_BLOCK so a cached run is reproducible; set QB_FORK_BLOCK=0 to fork at latest.
///
///   forge test --match-path 'test/fork/ForkInvariants.t.sol' -vv
abstract contract ForkSetUp is InvariantsBase {
    uint256 internal forkId;

    function setUp() public virtual override {
        string memory rpc = vm.envOr("QB_FORK_RPC", string("https://ethereum-rpc.publicnode.com"));
        uint256 pinned = vm.envOr("QB_FORK_BLOCK", uint256(26586600));
        forkId = pinned == 0 ? vm.createSelectFork(rpc) : vm.createSelectFork(rpc, pinned);
        require(block.chainid == 1, "not a mainnet fork");
        // Deploy the whole system onto the forked state. Base.setUp() warps/rolls to a fixed clock
        // for the sale window; the mainnet chain id and base fee carry through.
        super.setUp();
    }
}

contract ForkInvariantsTest is ForkSetUp {
    function setUp() public override {
        super.setUp();
        targetContract(address(handler));
    }

    function invariant_fork_saleMoneyIsExact() public view {
        _saleMoneyIsExact();
    }

    function invariant_fork_feesAreExact() public view {
        _feesAreExact();
    }

    function invariant_fork_sealedBoysOnlyMoveByTheirSeal() public view {
        _sealedBoysOnlyMoveByTheirSeal();
    }

    function invariant_fork_theBoxHolds() public view {
        _theBoxHolds();
    }

    function invariant_fork_sealsStaySealsAndCountersOnlyGrow() public view {
        _sealsStaySealsAndCountersOnlyGrow();
    }

    function invariant_fork_supplyAndWalletLimits() public view {
        _supplyAndWalletLimits();
    }
}

/// The random-lives Monte Carlo, forked. Reuses MonteCarloTest's logic verbatim; only setUp forks.
contract ForkMonteCarloTest is MonteCarloTest {
    uint256 internal forkId;

    function setUp() public override {
        string memory rpc = vm.envOr("QB_FORK_RPC", string("https://ethereum-rpc.publicnode.com"));
        uint256 pinned = vm.envOr("QB_FORK_BLOCK", uint256(26586600));
        forkId = pinned == 0 ? vm.createSelectFork(rpc) : vm.createSelectFork(rpc, pinned);
        require(block.chainid == 1, "not a mainnet fork");
        console2.log("FORK chainid", block.chainid);
        console2.log("FORK block", block.number);
        console2.log("FORK basefee", block.basefee);
        super.setUp();
    }
}
