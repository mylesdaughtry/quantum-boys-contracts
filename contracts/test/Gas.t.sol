// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {console} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {OfferMarket} from "./QuantumBoys.t.sol";

/// Gas for the everyday steps, with the mock verifiers. Add the real verifiers' cost on top:
/// about 3.99M per Falcon signature checked (test/FalconVerifier.t.sol) and about 2.04M per
/// SLH-DSA signature (test/SlhDsaVerifier.t.sol; measured in place in test/SlhDsaEndToEnd.t.sol).
contract GasTest is Base {
    function _measure(string memory name) internal returns (uint256 used) {
        used = vm.stopSnapshotGas(name);
        console.log(name, used);
    }

    function test_gas_everydaySteps() public {
        vm.warp(boys.publicStart()); // the public sale
        vm.deal(bob, 1 ether);

        vm.prank(bob, bob);
        vm.startSnapshotGas("mint 1 (to a wallet)");
        boys.mint(bob, 1);
        _measure("mint 1 (to a wallet)");

        vm.prank(alice, alice);
        vm.startSnapshotGas("mint 6 (to a wallet)");
        boys.mint(alice, 6);
        _measure("mint 6 (to a wallet)");

        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        bytes32 d = factory.createDigest(main, backup, WAIT);
        bytes memory s1 = _sign(address(falcon), alicePk, d);
        bytes memory s2 = _sign(address(slh), aliceBackupPk, d);
        vm.startSnapshotGas("createSeal (+1 Falcon +1 SLH-DSA check)");
        Seal seal = Seal(payable(factory.createSeal(main, alicePk, s1, backup, aliceBackupPk, s2, WAIT)));
        _measure("createSeal (+1 Falcon +1 SLH-DSA check)");

        vm.prank(alice);
        vm.startSnapshotGas("seal a Boy (plain transfer into the Seal)");
        boys.transferFrom(alice, address(seal), 2);
        _measure("seal a Boy (plain transfer into the Seal)");
        vm.startPrank(alice);
        for (uint256 id = 3; id <= 6; ++id) {
            boys.transferFrom(alice, address(seal), id);
        }
        vm.stopPrank();

        // move a sealed Boy out: queue (the signature is checked here), wait, run
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 2)));
        Seal.Terms memory terms = _terms(0);
        bytes memory sig = _signExec(seal, alicePk, calls, terms);
        uint256 n = seal.nonce();
        vm.startSnapshotGas("queue an order (+1 Falcon check)");
        seal.queue(calls, terms, alicePk, sig);
        _measure("queue an order (+1 Falcon check)");
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.startSnapshotGas("run: move a sealed Boy out (no signature)");
        seal.run(calls, terms, n);
        _measure("run: move a sealed Boy out (no signature)");

        // the same move with both keys, no wait
        calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 5)));
        terms = _terms(0);
        bytes32 bd = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory ms = _sign(address(falcon), alicePk, bd);
        bytes memory bs = _sign(address(slh), aliceBackupPk, bd);
        vm.startSnapshotGas("executeWithBoth: move a sealed Boy out (+1 Falcon +1 SLH-DSA check)");
        seal.executeWithBoth(calls, terms, alicePk, ms, aliceBackupPk, bs);
        _measure("executeWithBoth: move a sealed Boy out (+1 Falcon +1 SLH-DSA check)");

        // accept an offer in one signed action
        OfferMarket market = new OfferMarket(boys);
        vm.prank(bob);
        uint256 offerId = market.offer{value: 0.5 ether}(3);
        calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(market), true)));
        calls[1] = Seal.Call(address(market), 0, abi.encodeCall(OfferMarket.accept, (offerId)));
        terms = _terms(0);
        sig = _signExec(seal, alicePk, calls, terms);
        n = seal.nonce();
        seal.queue(calls, terms, alicePk, sig);
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.startSnapshotGas("run: accept an offer");
        seal.run(calls, terms, n);
        _measure("run: accept an offer");

        // list, then buy
        calls = _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (4, 0.4 ether, vm.getBlockTimestamp() + 7 days, boys.revealSeed() == 0)));
        terms = _terms(0);
        sig = _signExec(seal, alicePk, calls, terms);
        n = seal.nonce();
        seal.queue(calls, terms, alicePk, sig);
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.startSnapshotGas("run: list a sealed Boy");
        seal.run(calls, terms, n);
        _measure("run: list a sealed Boy");
        vm.prank(bob);
        vm.startSnapshotGas("buy a listed Boy (no signature)");
        boys.buy{value: 0.4 ether}(4, bob);
        _measure("buy a listed Boy (no signature)");

        // the alarm
        bytes memory ls = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.startSnapshotGas("lockdown (+1 SLH-DSA check)");
        seal.lockdown(aliceBackupPk, ls);
        _measure("lockdown (+1 SLH-DSA check)");

        // recovery
        Seal.Key memory none;
        bytes memory newPk = bytes("new key");
        Seal.Key memory nm = _key(address(falcon), newPk);
        bytes memory rsig = _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, seal.recoveryId()));
        vm.startSnapshotGas("startRecovery (+1 SLH-DSA check)");
        seal.startRecovery(nm, none, aliceBackupPk, rsig);
        _measure("startRecovery (+1 SLH-DSA check)");
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, address(falcon), newPk);
        vm.startSnapshotGas("finishRecovery (+1 Falcon check)");
        seal.finishRecovery(newPk, pop, "", "");
        _measure("finishRecovery (+1 Falcon check)");

        vm.deal(address(boys), 1); // minting is free: withdraw only ever moves stray ETH
        vm.startSnapshotGas("withdraw");
        boys.withdraw();
        _measure("withdraw");
    }
}
