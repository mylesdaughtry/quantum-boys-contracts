// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";

/// REVIEW NOTE (info). The 10-per-wallet cap is keyed on tx.origin, so mints that Seals make as
/// signed actions count against whoever relays them: one shared relayer serves 10 Boys in total.
/// Passes only while the cap is keyed on tx.origin.
contract RelayerSharesMintCapTest is Base {
    function test_twoSealsThroughOneRelayer_secondMintRefused() public {
        Seal a = _aliceSeal();
        Seal b = _sealFor(bytes("bob falcon"), bytes("bob backup"));
        vm.deal(address(a), 1 ether);
        vm.deal(address(b), 1 ether);
        vm.warp(mintStart);
        uint256 cost = boys.PRICE() * 10;

        Seal.Call[] memory ca = _call(address(boys), cost, abi.encodeCall(QuantumBoys.mint, (address(a), 10)));
        Seal.Terms memory t = _terms(0);
        bytes memory sa = _signExec(a, alicePk, ca, t);
        vm.prank(relayer, relayer);
        a.execute(ca, t, alicePk, sa);
        assertEq(boys.balanceOf(address(a)), 10);

        bytes memory bobPk = bytes("bob falcon");
        Seal.Call[] memory cb = _call(address(boys), boys.PRICE(), abi.encodeCall(QuantumBoys.mint, (address(b), 1)));
        bytes memory sb = _signExec(b, bobPk, cb, t);
        vm.prank(relayer, relayer);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(QuantumBoys.WalletLimit.selector))
        );
        b.execute(cb, t, bobPk, sb);
    }
}
