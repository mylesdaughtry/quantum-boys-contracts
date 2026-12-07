// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {IQuantumBoysRenderer} from "../../src/interfaces/IQuantumBoysRenderer.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";

/// Stands in for a Safe/splitter: a payable fallback that returns nothing.
contract SilentFallback {
    fallback() external payable {}
}

/// A contract with no receive/fallback at all (e.g. a mistyped treasury contract).
contract NoReceive {}

/// Deploys the canary later, at an address predicted in advance.
contract CanaryDeployer {
    function deploy(uint256[2][4] memory points, uint16[4] memory shares) external returns (QuantumBoysCanary) {
        return new QuantumBoysCanary(points, shares);
    }
}

/// PoC: the QuantumBoys constructor only rejects address(0). Each test passes while the problem
/// exists and asserts the bad outcome of one wrong (non-zero) constructor argument.
contract QuantumBoysConstructorPoC is Base {
    function _boysWith(address canary_, IQuantumBoysRenderer renderer_, SealFactory factory_, address payable treasury_)
        internal
        returns (QuantumBoys b)
    {
        b = new QuantumBoys(factory_, canary_, renderer_, treasury_, mintStart);
    }

    function _mintOn(QuantumBoys b, uint256 n) internal {
        if (vm.getBlockTimestamp() < mintStart) vm.warp(mintStart);
        vm.deal(alice, 100 ether);
        vm.prank(alice);
        b.mint{value: b.PRICE() * n}(alice, n);
    }

    function _sellOutOn(QuantumBoys b) internal {
        uint256 left = b.MAX_SUPPLY() - b.totalMinted();
        while (left > 0) {
            uint256 n = left > 10 ? 10 : left;
            _mintOn(b, n);
            left -= n;
        }
    }

    function _points() internal view returns (uint256[2][4] memory p) {
        for (uint256 r = 1; r <= 4; ++r) {
            QuantumBoysCanary.Rung memory info = canary.rungInfo(r);
            p[r - 1] = [info.x, info.y];
        }
    }

    // ---------------------------------------------------------------- Path B: EOA canary

    /// The rung-4 address (printed by canary/script/Deploy.s.sol right before "give this address
    /// to the Boy contract") is an EOA. Boys accepts it, sends it the full 1 ETH canary share,
    /// and tokenURI reverts for every Boy forever, despite the try/catch in _canaryFallen.
    function test_poc_eoaCanary_redirectsShareAndBricksEveryTokenURI() public {
        address rung4 = canary.rung4Address();
        assertEq(rung4.code.length, 0, "rung 4 address is an EOA");

        QuantumBoys b = _boysWith(rung4, renderer, factory, treasury);
        _sellOutOn(b);

        vm.expectEmit(address(b));
        emit QuantumBoys.CanaryFunded(1 ether);
        b.withdraw();

        assertEq(rung4.balance, 1 ether, "1 ETH canary share sent to the rung-4 EOA");
        assertEq(b.canaryOwed(), 0);
        assertEq(address(canary).balance, 0, "the real canary got nothing");
        assertEq(treasury.balance, 512 * 0.015 ether - 1 ether);

        // try/catch does not catch the ABI-decode failure on empty return data.
        vm.expectRevert();
        b.tokenURI(1);
        vm.expectRevert();
        b.tokenURI(512);
    }

    /// A contract whose fallback succeeds with no return data (Safe without a handler,
    /// splitter...) also bricks tokenURI. A contract with no fallback at all is handled.
    function test_poc_silentFallbackCanary_bricksTokenURI_butNoFallbackIsCaught() public {
        SilentFallback silent = new SilentFallback();
        QuantumBoys b = _boysWith(address(silent), renderer, factory, treasury);
        _mintOn(b, 1);
        vm.expectRevert();
        b.tokenURI(1);

        NoReceive plain = new NoReceive();
        QuantumBoys b2 = _boysWith(address(plain), renderer, factory, treasury);
        _mintOn(b2, 1);
        assertGt(bytes(b2.tokenURI(1)).length, 0, "a reverting canary is caught");
    }

    // ---------------------------------------------------------------- Path A: canary deployed late

    /// Boys is deployed with the canary's predicted address before the canary exists. Sale money
    /// sent before the canary is deployed lands in its balance but in no rung's bounty, and the
    /// canary has no sweep: after all four rungs fall and are paid, the claimant gets nothing and
    /// the ETH is stuck forever.
    function test_poc_canaryDeployedAfterBoys_strandsCanaryShare() public {
        CanaryDeployer deployer = new CanaryDeployer();
        address predicted = vm.computeCreateAddress(address(deployer), vm.getNonce(address(deployer)));
        assertEq(predicted.code.length, 0);

        QuantumBoys b = _boysWith(predicted, renderer, factory, treasury);
        _sellOutOn(b);
        b.withdraw();
        assertEq(predicted.balance, 1 ether, "1 ETH sent to the not-yet-deployed canary");

        // Meanwhile tokenURI is broken for everyone.
        vm.expectRevert();
        b.tokenURI(1);

        // The canary is deployed at the predicted address.
        uint256[2][4] memory pts = _points();
        QuantumBoysCanary late = deployer.deploy(pts, [uint16(4000), 3500, 2000, 500]);
        assertEq(address(late), predicted);
        assertEq(address(late).balance, 1 ether);
        for (uint256 r = 1; r <= 4; ++r) {
            assertEq(late.rungInfo(r).bounty, 0, "the 1 ETH is in no rung's bounty");
        }

        // Every rung falls and is paid out: the claimant receives nothing.
        canary = late; // _breakRung works on `canary`
        for (uint256 r = 1; r <= 4; ++r) {
            _breakRung(r);
        }
        vm.warp(vm.getBlockTimestamp() + 7 days);
        address claimant = makeAddr("quantum attacker");
        for (uint256 r = 1; r <= 4; ++r) {
            late.payout(r);
        }
        assertEq(claimant.balance, 0, "claimant got nothing");
        assertEq(address(late).balance, 1 ether, "1 ETH stranded in the canary forever");
    }

    // ---------------------------------------------------------------- other immutables

    function test_poc_rendererWithNoCode_bricksTokenURI() public {
        QuantumBoys b = _boysWith(address(canary), IQuantumBoysRenderer(makeAddr("typo renderer")), factory, treasury);
        _mintOn(b, 1); // sale works and takes money
        assertEq(b.ownerOf(1), alice);
        vm.expectRevert();
        b.tokenURI(1);
    }

    function test_poc_factoryWithNoCode_bricksEveryMint() public {
        QuantumBoys b = _boysWith(address(canary), renderer, SealFactory(makeAddr("typo factory")), treasury);
        vm.warp(mintStart);
        vm.prank(alice);
        vm.expectRevert();
        b.mint{value: 0.015 ether}(alice, 1);
    }

    function test_poc_treasuryRejectingEth_strandsTreasuryShare() public {
        NoReceive badTreasury = new NoReceive();
        QuantumBoys b = _boysWith(address(canary), renderer, factory, payable(address(badTreasury)));
        _sellOutOn(b);

        vm.expectRevert(QuantumBoys.PayFailed.selector);
        b.withdraw();

        b.fundCanary(); // only the canary share can leave
        assertEq(address(canary).balance, 1 ether);
        assertEq(address(b).balance, 512 * 0.015 ether - 1 ether, "6.68 ETH stuck");

        vm.expectRevert(QuantumBoys.PayFailed.selector);
        b.withdraw();
    }

    function test_poc_mintStartInMilliseconds_neverOpens() public {
        QuantumBoys b = new QuantumBoys(factory, address(canary), renderer, treasury, mintStart * 1000);
        vm.warp(4_102_444_800); // year 2100
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.NotStarted.selector);
        b.mint{value: 0.015 ether}(alice, 1);
    }
}
