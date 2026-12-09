// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC2981} from "@openzeppelin/contracts/interfaces/IERC2981.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {RoyaltySplitter} from "../src/RoyaltySplitter.sol";

contract MockToken is ERC20 {
    constructor() ERC20("Wrapped Ether", "WETH") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// Pays with Solidity's `transfer`: 2,300 gas, as some marketplaces pay royalties.
contract StingyPayer {
    function pay(address payable to) external payable {
        to.transfer(msg.value);
    }
}

/// A payee that tries to pay out again while it is being paid.
contract Reentrant {
    RoyaltySplitter public splitter;
    bytes4 public seen;

    function aim(RoyaltySplitter s) external {
        splitter = s;
    }

    receive() external payable {
        try splitter.split() {}
        catch (bytes memory e) {
            seen = bytes4(e);
        }
    }
}

/// The 10% fee on sales in the built-in market, the royalty other markets are asked for, and how
/// the fee is paid out: half to the treasury, half to the artist's Seal.
contract FeeTest is Base {
    RoyaltySplitter splitter;

    event Split(address indexed token, uint256 toTreasury, uint256 toArtist);

    function setUp() public override {
        super.setUp();
        splitter = boys.royaltySplitter();
        vm.warp(boys.publicStart()); // the public sale
    }

    function _listed(address seller, uint256 price) internal returns (uint256 id) {
        _mint(seller, 1);
        id = boys.totalMinted();
        blindNow = boys.revealSeed() == 0;
        vm.prank(seller);
        boys.list(id, price, vm.getBlockTimestamp() + 1 days, blindNow);
    }

    // ------------------------------------------------------------ the fee on a sale here

    function test_fee_theSellerGets90AndTheSplitter10() public {
        uint256 id = _listed(alice, 1 ether);
        uint256 a0 = alice.balance;
        uint256 b0 = address(boys).balance;
        vm.expectEmit(address(boys));
        emit QuantumBoys.Sold(id, alice, bob, 1 ether);
        vm.prank(bob);
        boys.buy{value: 1 ether}(id, bob);
        assertEq(alice.balance - a0, 0.9 ether);
        assertEq(address(splitter).balance, 0.1 ether);
        assertEq(address(boys).balance, b0, "the fee never sits in the Boys contract");
        assertEq(boys.proceedsOwed(), 0);
    }

    function test_fee_roundsDown() public {
        assertEq(boys.FEE_PERCENT(), 10);
        assertEq(boys.feeOf(0), 0);
        assertEq(boys.feeOf(9), 0);
        assertEq(boys.feeOf(19), 1);
        assertEq(boys.feeOf(1 ether), 0.1 ether);
        assertEq(boys.feeOf(type(uint256).max), type(uint256).max / 10); // no overflow

        uint256 id = _listed(alice, 19);
        uint256 a0 = alice.balance;
        vm.prank(bob);
        boys.buy{value: 19}(id, bob);
        assertEq(alice.balance - a0, 18);
        assertEq(address(splitter).balance, 1);

        // under 10 wei there is no fee, and nothing is sent to the splitter
        id = _listed(alice, 9);
        a0 = alice.balance;
        vm.expectCall(address(splitter), bytes(""), 0);
        vm.prank(bob);
        boys.buy{value: 9}(id, bob);
        assertEq(alice.balance - a0, 9);
        assertEq(address(splitter).balance, 1);
    }

    function test_fee_aSealSellerGets90Too() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (1, 2 ether, vm.getBlockTimestamp() + 1 days, boys.revealSeed() == 0))));
        vm.prank(bob);
        boys.buy{value: 2 ether}(1, bob);
        assertEq(address(seal).balance, 1.8 ether);
        assertEq(address(splitter).balance, 0.2 ether);
    }

    /// If the fee can't be delivered, the sale doesn't happen (the real splitter always takes it;
    /// here its code is swapped for one that refuses ETH).
    function test_fee_undeliveredStopsTheSale() public {
        uint256 id = _listed(alice, 1 ether);
        vm.etch(address(splitter), type(MockToken).runtimeCode);
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.PayFailed.selector);
        boys.buy{value: 1 ether}(id, bob);
        assertEq(boys.ownerOf(id), alice);
    }

    /// The mint money and the fee stay apart: withdraw sends the treasury only the mint money.
    /// The fee goes to the splitter, never through withdraw; a free mint leaves nothing to withdraw.
    function test_fee_neverReachesWithdraw() public {
        uint256 id = _listed(alice, 1 ether);
        vm.prank(bob);
        boys.buy{value: 1 ether}(id, bob);
        vm.expectRevert(QuantumBoys.NothingToWithdraw.selector);
        boys.withdraw();
        assertEq(address(splitter).balance, 0.1 ether);
    }

    // ------------------------------------------------------------ other marketplaces

    function test_royalty_otherMarketsAreAskedFor10PercentToTheSplitter() public view {
        (address to, uint256 amount) = boys.royaltyInfo(1, 2 ether);
        assertEq(to, address(splitter));
        assertEq(amount, 0.2 ether);
        (to, amount) = boys.royaltyInfo(512, 1 ether); // any Boy, minted or not
        assertEq(to, address(splitter));
        assertEq(amount, 0.1 ether);
        (, amount) = boys.royaltyInfo(1, type(uint256).max);
        assertEq(amount, type(uint256).max / 10);
        assertTrue(boys.supportsInterface(type(IERC2981).interfaceId));
        assertTrue(boys.supportsInterface(0x49064906)); // ERC-4906 still
        assertTrue(boys.supportsInterface(type(IERC721).interfaceId));
        assertFalse(boys.supportsInterface(0xffffffff));
    }

    function test_royalty_arrivesEvenWith2300Gas() public {
        StingyPayer payer = new StingyPayer();
        payer.pay{value: 1 ether}(payable(address(splitter)));
        assertEq(address(splitter).balance, 1 ether);
    }

    // ------------------------------------------------------------ paying out

    function test_split_halfToEachAndTheOddWeiToTheTreasury() public {
        vm.deal(address(splitter), 3);
        uint256 t0 = address(treasury).balance;
        vm.expectEmit(address(splitter));
        emit Split(address(0), 2, 1);
        vm.prank(bob); // anyone
        splitter.split();
        assertEq(address(treasury).balance - t0, 2);
        assertEq(artist.balance, 1);
        assertEq(address(splitter).balance, 0);
        vm.expectRevert(RoyaltySplitter.NothingToSplit.selector);
        splitter.split();
    }

    /// The artist's Seal doesn't exist yet: their half waits at its address, and once the artist
    /// makes the Seal from their keys, they can spend it like any of the Seal's money.
    function test_split_theArtistsHalfWaitsForTheirSeal() public {
        uint256 id = _listed(alice, 1 ether);
        vm.prank(bob);
        boys.buy{value: 1 ether}(id, bob);
        splitter.split();
        assertEq(artist.code.length, 0);
        assertEq(artist.balance, 0.05 ether);

        Seal s = _artistSeal();
        assertEq(address(s).balance, 0.05 ether);
        uint256 b0 = bob.balance;
        _exec(s, ARTIST_PK, _call(bob, 0.05 ether, ""));
        assertEq(bob.balance - b0, 0.05 ether);

        // and later fees go straight into it
        id = _listed(alice, 2 ether);
        vm.prank(bob);
        boys.buy{value: 2 ether}(id, bob);
        splitter.split();
        assertEq(address(s).balance, 0.1 ether);
    }

    function test_splitToken_halfToEach() public {
        MockToken weth = new MockToken();
        weth.mint(address(splitter), 101);
        vm.expectEmit(address(splitter));
        emit Split(address(weth), 51, 50);
        vm.prank(bob);
        splitter.splitToken(IERC20(address(weth)));
        assertEq(weth.balanceOf(address(treasury)), 51);
        assertEq(weth.balanceOf(artist), 50);
        vm.expectRevert(RoyaltySplitter.NothingToSplit.selector);
        splitter.splitToken(IERC20(address(weth)));
        // ETH held is untouched by a token payout
        vm.deal(address(splitter), 1 ether);
        weth.mint(address(splitter), 2);
        splitter.splitToken(IERC20(address(weth)));
        assertEq(address(splitter).balance, 1 ether);
    }

    /// A payee can't pay out again while being paid (here a stand-alone splitter, since the real
    /// one only ever pays Seals, which can't do this).
    function test_split_cantRunInsideItself() public {
        Reentrant r = new Reentrant();
        RoyaltySplitter s = new RoyaltySplitter(payable(address(r)), payable(bob));
        r.aim(s);
        vm.deal(address(s), 10);
        s.split();
        assertEq(r.seen(), RoyaltySplitter.Reentrant.selector);
        assertEq(address(r).balance, 5);
        assertEq(address(s).balance, 0);
    }

    function test_split_refusedPaymentStopsIt() public {
        RoyaltySplitter s = new RoyaltySplitter(payable(address(new MockToken())), payable(bob)); // takes no ETH
        vm.deal(address(s), 10);
        vm.expectRevert(RoyaltySplitter.PayFailed.selector);
        s.split();
        RoyaltySplitter s2 = new RoyaltySplitter(payable(bob), payable(address(new MockToken())));
        vm.deal(address(s2), 10);
        vm.expectRevert(RoyaltySplitter.PayFailed.selector);
        s2.split();
    }
}
