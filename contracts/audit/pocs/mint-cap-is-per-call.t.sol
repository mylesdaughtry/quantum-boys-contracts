// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {console} from "forge-std/console.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";

/// Calls mint() again and again inside ONE transaction. MAX_PER_TX is only checked per call.
contract BulkMinter {
    uint256 public calls;

    /// Buys until the sale is over or gas runs low (so it also works under a per-tx gas cap).
    function buy(QuantumBoys boys) external payable {
        uint256 price = boys.PRICE();
        while (boys.totalMinted() < boys.MAX_SUPPLY() && gasleft() > 600_000) {
            uint256 left = boys.MAX_SUPPLY() - boys.totalMinted();
            uint256 n = left > 10 ? 10 : left;
            boys.mint{value: n * price}(address(this), n);
            ++calls;
        }
        // hand back whatever was not spent
        (bool ok,) = msg.sender.call{value: address(this).balance}("");
        require(ok);
    }

    receive() external payable {}
}

contract MintCapIsPerCallPoC is Base {
    address attacker = makeAddr("attacker");
    uint256 constant EIP7825_TX_GAS_CAP = 16_777_216; // 2^24, active on mainnet since Fusaka

    /// README: "mint(to, quantity), up to 10 per transaction". One transaction buys all 512.
    function test_oneTransactionBuysWholeSale() public {
        vm.warp(mintStart);
        BulkMinter bulk = new BulkMinter();
        vm.deal(attacker, 7.68 ether);

        uint256 g = gasleft();
        vm.prank(attacker);
        bulk.buy{value: 7.68 ether}(boys); // a single external call = a single transaction
        uint256 used = g - gasleft();
        console.log("gas for all 512 Boys in one tx:", used);
        console.log("mint() calls inside that tx:   ", bulk.calls());

        assertEq(boys.totalMinted(), 512, "sale is over");
        assertEq(boys.balanceOf(address(bulk)), 512, "one address holds every Boy");
        assertEq(boys.ownerOf(1), address(bulk));
        assertEq(boys.ownerOf(512), address(bulk));
        assertEq(bulk.calls(), 52, "52 calls of <=10 each, all in one transaction");
        assertGt(512, boys.MAX_PER_TX(), "far above the documented 10 per transaction");
        // Fits a 60M-gas mainnet block / any L2, but not one EIP-7825 transaction:
        assertGt(used, EIP7825_TX_GAS_CAP);
        // Money split is still exact (no funds lost): this is a fairness / doc issue only.
        assertEq(address(boys).balance, 7.68 ether);
        assertEq(boys.canaryOwed(), 1 ether);
    }

    /// With the EIP-7825 per-transaction gas cap it takes two transactions (same block is fine).
    function test_twoCappedTransactionsBuyWholeSale() public {
        vm.warp(mintStart);
        BulkMinter bulk = new BulkMinter();
        vm.deal(attacker, 7.68 ether);

        vm.prank(attacker);
        bulk.buy{value: 7.68 ether, gas: EIP7825_TX_GAS_CAP - 21_000}(boys);
        uint256 afterFirst = boys.totalMinted();
        console.log("Boys bought by tx #1 (16.7M gas cap):", afterFirst);
        assertGt(afterFirst, 10 * boys.MAX_PER_TX(), "one tx already buys >100, not 10");

        vm.prank(attacker);
        bulk.buy{value: attacker.balance, gas: EIP7825_TX_GAS_CAP - 21_000}(boys);
        assertEq(boys.totalMinted(), 512);
        assertEq(boys.balanceOf(address(bulk)), 512, "two transactions took the whole sale");
    }

    /// The project's own Seal batches several mint() calls into one transaction too.
    function test_sealBatchMintsMoreThanTenInOneTx() public {
        vm.warp(mintStart);
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        Seal.Call[] memory calls = new Seal.Call[](5);
        for (uint256 i; i < 5; ++i) {
            calls[i] = Seal.Call(
                address(boys), 10 * boys.PRICE(), abi.encodeCall(QuantumBoys.mint, (address(seal), 10))
            );
        }
        _exec(seal, alicePk, calls, 0); // one relayer transaction
        assertEq(boys.balanceOf(address(seal)), 50, "50 Boys minted in one transaction");
    }

    /// The cap that does exist: one call cannot ask for 11.
    function test_capIsOnlyPerCall() public {
        vm.warp(mintStart);
        vm.deal(attacker, 1 ether);
        vm.prank(attacker);
        vm.expectRevert(QuantumBoys.BadQuantity.selector);
        boys.mint{value: 11 * 0.015 ether}(attacker, 11);
    }
}
