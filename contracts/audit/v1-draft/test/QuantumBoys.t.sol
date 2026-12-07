// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC4906} from "@openzeppelin/contracts/interfaces/IERC4906.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";

contract RefusingCanary {
    function fallenMask() external pure returns (uint256) {
        return 0;
    }

    receive() external payable {
        revert("closed");
    }
}

contract QuantumBoysTest is Base {
    // ------------------------------------------------------------ sale

    function test_constants() public view {
        assertEq(boys.MAX_SUPPLY(), 512);
        assertEq(boys.PRICE(), 0.015 ether);
        assertEq(boys.CANARY_CUT(), 0.001953125 ether);
        assertEq(boys.CANARY_CUT() * 512, 1 ether, "a sellout must send exactly 1 ETH");
    }

    function test_mint_notBeforeStart() public {
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.NotStarted.selector);
        boys.mint{value: 0.015 ether}(alice, 1);
    }

    function test_mint_assignsIdsAndReservesCanaryShare() public {
        _mint(alice, 3);
        _mint(bob, 2);
        assertEq(boys.ownerOf(1), alice);
        assertEq(boys.ownerOf(3), alice);
        assertEq(boys.ownerOf(4), bob);
        assertEq(boys.ownerOf(5), bob);
        assertEq(boys.totalMinted(), 5);
        assertEq(boys.canaryOwed(), 5 * boys.CANARY_CUT());
        assertEq(address(boys).balance, 5 * 0.015 ether);
        assertTrue(boys.seedOf(1) != boys.seedOf(2));
    }

    function test_mint_rejectsBadInput() public {
        vm.warp(mintStart);
        vm.startPrank(alice);
        vm.expectRevert(QuantumBoys.BadQuantity.selector);
        boys.mint{value: 0}(alice, 0);
        vm.expectRevert(QuantumBoys.BadQuantity.selector);
        boys.mint{value: 11 * 0.015 ether}(alice, 11);
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.mint{value: 0.014 ether}(alice, 1);
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.mint{value: 0.031 ether}(alice, 2);
        vm.stopPrank();
    }

    function test_mint_soldOut() public {
        _sellOut();
        assertEq(boys.totalMinted(), 512);
        assertEq(boys.ownerOf(512), alice);
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.SoldOut.selector);
        boys.mint{value: 0.015 ether}(alice, 1);
    }

    function test_mint_cannotOverflowPastSupply() public {
        for (uint256 i; i < 50; ++i) {
            _mint(alice, 10);
        }
        _mint(alice, 8); // 508
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.SoldOut.selector);
        boys.mint{value: 5 * 0.015 ether}(alice, 5);
        _mint(alice, 4);
        assertEq(boys.totalMinted(), 512);
    }

    // ------------------------------------------------------------ money

    /// The headline numbers: 7.68 ETH raised, exactly 1 ETH to the canary, 6.68 ETH to the treasury.
    function test_sellout_moneySplit() public {
        _sellOut();
        assertEq(address(boys).balance, 7.68 ether);
        vm.prank(bob); // anyone can trigger it
        boys.withdraw();
        assertEq(address(canary).balance, 1 ether, "canary");
        assertEq(treasury.balance, 6.68 ether, "treasury");
        assertEq(address(boys).balance, 0);
        assertEq(boys.canaryOwed(), 0);
        // The canary splits its 1 ETH 40 / 35 / 20 / 5 across the rungs.
        assertEq(canary.rungInfo(1).bounty, 0.40 ether);
        assertEq(canary.rungInfo(2).bounty, 0.35 ether);
        assertEq(canary.rungInfo(3).bounty, 0.20 ether);
        assertEq(canary.rungInfo(4).bounty, 0.05 ether);
    }

    function test_withdraw_canRunDuringTheSale() public {
        _mint(alice, 10);
        boys.withdraw();
        _mint(bob, 6);
        boys.withdraw();
        assertEq(address(canary).balance, 16 * boys.CANARY_CUT());
        assertEq(treasury.balance, 16 * (0.015 ether - boys.CANARY_CUT()));
        vm.expectRevert(QuantumBoys.NothingToWithdraw.selector);
        boys.withdraw();
    }

    function test_fundCanary_alone() public {
        _mint(alice, 2);
        boys.fundCanary();
        assertEq(address(canary).balance, 2 * boys.CANARY_CUT());
        assertEq(treasury.balance, 0);
        boys.fundCanary(); // nothing owed: no-op
    }

    /// Once every rung has fallen the canary takes no more money; its share goes to the treasury.
    function test_canaryFullyFallen_shareGoesToTreasury() public {
        for (uint256 rung = 1; rung <= 4; ++rung) {
            _breakRung(rung);
        }
        assertEq(canary.fallenMask(), 0xF);
        _mint(alice, 4);
        vm.expectEmit(address(boys));
        emit QuantumBoys.CanaryClosed(4 * boys.CANARY_CUT());
        boys.withdraw();
        assertEq(treasury.balance, 4 * 0.015 ether);
        assertEq(address(canary).balance, 0);
    }

    /// Some rungs fallen: the money still goes to the canary, split over the rungs left.
    function test_canaryPartlyFallen_stillFunded() public {
        _breakRung(1);
        _breakRung(2);
        _mint(alice, 10);
        boys.withdraw();
        assertEq(address(canary).balance, 10 * boys.CANARY_CUT());
        assertEq(canary.rungInfo(1).bounty, 0);
        assertEq(canary.rungInfo(2).bounty, 0);
        uint256 owed = 10 * boys.CANARY_CUT();
        assertEq(canary.rungInfo(3).bounty + canary.rungInfo(4).bounty, owed);
        assertEq(canary.rungInfo(4).bounty, owed * 500 / 2500);
    }

    /// A canary that refuses money (and has not fallen) never blocks the treasury.
    function test_canaryRefuses_treasuryStillPaid() public {
        RefusingCanary bad = new RefusingCanary();
        QuantumBoys b = new QuantumBoys(factory, address(bad), renderer, treasury, mintStart);
        vm.warp(mintStart);
        vm.prank(alice);
        b.mint{value: 0.15 ether}(alice, 10);
        vm.expectRevert(QuantumBoys.CanaryRefused.selector);
        b.fundCanary();
        b.withdraw();
        assertEq(treasury.balance, 10 * (0.015 ether - b.CANARY_CUT()));
        assertEq(address(b).balance, 10 * b.CANARY_CUT(), "canary share stays reserved");
        assertEq(b.canaryOwed(), 10 * b.CANARY_CUT());
    }

    // ------------------------------------------------------------ sealing

    function test_mintStraightIntoSeal() public {
        Seal seal = _aliceSeal();
        vm.expectEmit(address(boys));
        emit QuantumBoys.Sealed(1, address(seal));
        _mint(address(seal), 1);
        assertTrue(boys.isSealed(1));
    }

    function test_sealByTransfer_revealsArt() public {
        Seal seal = _aliceSeal();
        _mint(alice, 1);
        assertFalse(boys.isSealed(1));
        assertEq(boys.tokenURI(1), renderer.tokenURI(1, boys.seedOf(1), false, bytes32(0), 0));

        vm.expectEmit(address(boys));
        emit QuantumBoys.Sealed(1, address(seal));
        vm.expectEmit(address(boys));
        emit IERC4906.MetadataUpdate(1);
        vm.prank(alice);
        boys.safeTransferFrom(alice, address(seal), 1);

        assertTrue(boys.isSealed(1));
        assertEq(boys.tokenURI(1), renderer.tokenURI(1, boys.seedOf(1), true, seal.keyHash(), 0));
    }

    function test_sendingToPlainContractOrWallet_isNotSealed() public {
        _mint(alice, 1);
        vm.prank(alice);
        boys.transferFrom(alice, bob, 1);
        assertFalse(boys.isSealed(1));
        vm.prank(bob);
        boys.transferFrom(bob, address(canary), 1); // any contract that isn't a real Seal
        assertFalse(boys.isSealed(1));
    }

    /// A sealed Boy can't be moved by anyone else, and moves for its owner only with Falcon.
    function test_sealedBoy_movesOnlyWithFalcon() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721InsufficientApproval.selector, alice, 1));
        boys.transferFrom(address(seal), alice, 1);

        Seal.Call[] memory calls =
            _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 1)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory forged = falcon.sign(bytes("someone else's key"), abi.encodePacked(bytes32(0)));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.execute(calls, deadline, 0, alicePk, forged);

        vm.expectEmit(address(boys));
        emit QuantumBoys.Unsealed(1, address(seal));
        _exec(seal, alicePk, calls, 0);
        assertEq(boys.ownerOf(1), bob);
        assertFalse(boys.isSealed(1));
    }

    function test_sealToSeal_reSealsWithNewKey() public {
        Seal a = _aliceSeal();
        Seal b = _sealFor(bytes("bob falcon"), bytes("bob backup"));
        _mint(address(a), 1);
        vm.expectEmit(address(boys));
        emit QuantumBoys.Unsealed(1, address(a));
        vm.expectEmit(address(boys));
        emit QuantumBoys.Sealed(1, address(b));
        _exec(a, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(a), address(b), 1))), 0);
        assertTrue(boys.isSealed(1));
        assertEq(boys.tokenURI(1), renderer.tokenURI(1, boys.seedOf(1), true, b.keyHash(), 0));
    }

    // ------------------------------------------------------------ art and metadata

    function test_tokenURI_showsFallenRungs() public {
        _mint(alice, 1);
        _breakRung(1);
        _breakRung(3);
        assertEq(boys.tokenURI(1), renderer.tokenURI(1, boys.seedOf(1), false, bytes32(0), 0x5));
    }

    function test_tokenURI_unknownId() public {
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721NonexistentToken.selector, 1));
        boys.tokenURI(1);
    }

    function test_refreshMetadata() public {
        vm.expectEmit(address(boys));
        emit IERC4906.BatchMetadataUpdate(1, 512);
        boys.refreshMetadata();
    }

    function test_supportsInterface() public view {
        assertTrue(boys.supportsInterface(0x49064906)); // ERC-4906
        assertTrue(boys.supportsInterface(0x80ac58cd)); // ERC-721
        assertTrue(boys.supportsInterface(0x5b5e139f)); // ERC-721 metadata
        assertTrue(boys.supportsInterface(0x01ffc9a7)); // ERC-165
        assertFalse(boys.supportsInterface(0xffffffff));
    }

    function test_metadataIsValidDataUri() public {
        _mint(alice, 1);
        string memory uri = boys.tokenURI(1);
        bytes memory prefix = bytes("data:application/json;base64,");
        bytes memory u = bytes(uri);
        for (uint256 i; i < prefix.length; ++i) {
            assertEq(u[i], prefix[i]);
        }
    }

    // ------------------------------------------------------------ gas

    function test_gas_report() public {
        Seal seal = _aliceSeal();
        vm.warp(mintStart);
        vm.prank(alice);
        uint256 g = gasleft();
        boys.mint{value: 0.015 ether}(alice, 1);
        emit log_named_uint("mint 1 (mock verifier)", g - gasleft());
        vm.prank(alice);
        g = gasleft();
        boys.mint{value: 0.15 ether}(alice, 10);
        emit log_named_uint("mint 10", g - gasleft());
        vm.prank(alice);
        g = gasleft();
        boys.transferFrom(alice, address(seal), 1);
        emit log_named_uint("seal a Boy (transfer in; no signature needed)", g - gasleft());
    }
}
