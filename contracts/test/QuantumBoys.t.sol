// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC4906} from "@openzeppelin/contracts/interfaces/IERC4906.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {IQuantumBoysRenderer} from "../src/interfaces/IQuantumBoysRenderer.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";
import {ReenteringBuyer} from "./mocks/ReenteringBuyer.sol";

/// A marketplace holding buyers' ETH offers. A seller accepts with accept(); the market moves the
/// Boy with transferFrom, so it needs an approval. sweep() models a standing approval being abused.
contract OfferMarket {
    struct Offer {
        address buyer;
        uint256 id;
        uint256 price;
    }

    IERC721 public immutable nft;
    Offer[] public offers;

    constructor(IERC721 nft_) {
        nft = nft_;
    }

    function offer(uint256 id) external payable returns (uint256) {
        offers.push(Offer(msg.sender, id, msg.value));
        return offers.length - 1;
    }

    function accept(uint256 offerId) external {
        Offer memory o = offers[offerId];
        delete offers[offerId];
        address owner = nft.ownerOf(o.id);
        require(msg.sender == owner, "not owner");
        nft.transferFrom(owner, o.buyer, o.id);
        (bool ok,) = payable(owner).call{value: o.price}("");
        require(ok, "pay");
    }

    function sweep(address from, address to, uint256 id) external {
        nft.transferFrom(from, to, id);
    }
}

/// Runs a Seal's queued order, then, in the same transaction, tries to use the approval it gave.
contract SameTxAbuser {
    function run(
        Seal seal,
        Seal.Call[] calldata calls,
        Seal.Terms calldata terms,
        uint256 nonce,
        OfferMarket market,
        uint256 id
    ) external {
        seal.run(calls, terms, nonce);
        market.sweep(address(seal), address(this), id);
    }
}

/// Mints for many recipients in one transaction.
contract BulkMinter {
    function mintMany(QuantumBoys boys, uint256 rounds) external payable {
        for (uint256 i; i < rounds; ++i) {
            boys.mint(address(uint160(0xA000 + i)), boys.MAX_PER_WALLET());
        }
    }
}

contract NoReceiver {}

contract EthRefuser {
    receive() external payable {
        revert();
    }

    function list(QuantumBoys boys, uint256 id, uint256 price) external {
        boys.list(id, price, block.timestamp + 1 days, boys.revealSeed() == 0);
    }

    function claim(QuantumBoys boys) external {
        boys.claimProceeds();
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }
}

contract QuantumBoysTest is Base {
    OfferMarket market;

    function setUp() public override {
        super.setUp();
        market = new OfferMarket(boys);
    }

    // ------------------------------------------------------------ deploy

    function test_constants() public view {
        assertEq(boys.MAX_SUPPLY(), 512);
        assertEq(boys.PRICE(), 0, "free to mint");
        assertEq(boys.MAX_PER_WALLET(), 6);
        assertEq(boys.treasury(), address(treasury));
    }

    function test_constructor_checksItsAddresses() public {
        address payable t = payable(address(treasury));
        address noCode = makeAddr("no code");
        vm.expectRevert(QuantumBoys.BadSetup.selector);
        new QuantumBoys(SealFactory(noCode), renderer, t, artist, mintStart, mintEnd, allowlistRoot);
        vm.expectRevert(QuantumBoys.BadSetup.selector);
        new QuantumBoys(factory, IQuantumBoysRenderer(noCode), t, artist, mintStart, mintEnd, allowlistRoot);
        vm.expectRevert(QuantumBoys.BadSetup.selector);
        new QuantumBoys(factory, renderer, t, artist, mintStart, mintStart, allowlistRoot);
        // the treasury must be a Seal
        vm.expectRevert(QuantumBoys.TreasuryNotASeal.selector);
        new QuantumBoys(factory, renderer, payable(alice), artist, mintStart, mintEnd, allowlistRoot);
    }

    function test_constructor_theArtistIsASealOrItsAddress() public {
        address payable t = payable(address(treasury));
        vm.expectRevert(QuantumBoys.BadSetup.selector);
        new QuantumBoys(factory, renderer, t, payable(address(0)), mintStart, mintEnd, allowlistRoot);
        // code that isn't a factory Seal (here: the renderer) is refused
        vm.expectRevert(QuantumBoys.ArtistNotASeal.selector);
        new QuantumBoys(factory, renderer, t, payable(address(renderer)), mintStart, mintEnd, allowlistRoot);
        // a Seal that exists is fine, and so is the address of one not made yet (setUp's)
        address payable made = payable(address(_aliceSeal()));
        QuantumBoys b = new QuantumBoys(factory, renderer, t, made, mintStart, mintEnd, allowlistRoot);
        assertEq(b.royaltySplitter().artist(), made);
        assertEq(artist.code.length, 0);
        assertEq(boys.royaltySplitter().artist(), artist);
        assertEq(boys.royaltySplitter().treasury(), address(treasury));
    }

    // ------------------------------------------------------------ mint

    function test_mint_onlyDuringTheSale() public {
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.NotStarted.selector);
        boys.mint(alice, 1);
        vm.warp(mintEnd);
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.SaleOver.selector);
        boys.mint(alice, 1);
    }

    function test_mint_assignsIdsWithHiddenTraits() public {
        _mint(alice, 3);
        _mintFrom(bob, bob, 2);
        assertEq(boys.ownerOf(1), alice);
        assertEq(boys.ownerOf(3), alice);
        assertEq(boys.ownerOf(4), bob);
        assertEq(boys.totalMinted(), 5);
        assertEq(boys.revealSeed(), bytes32(0), "which Boy gets which art stays hidden until the reveal");
    }

    function test_mint_rejectsBadInput() public {
        vm.warp(boys.publicStart()); // the public sale
        vm.startPrank(alice, alice);
        vm.expectRevert(QuantumBoys.BadQuantity.selector);
        boys.mint{value: 0}(alice, 0);
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.mint{value: 1}(alice, 1); // free: any ETH sent is refused
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.mint{value: 0.03 ether}(alice, 2);
        address impl = factory.implementation();
        vm.expectRevert(QuantumBoys.BadRecipient.selector);
        boys.mint(impl, 1);
        address nr = address(new NoReceiver());
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721InvalidReceiver.selector, nr));
        boys.mint(nr, 1);
        vm.stopPrank();
    }

    function test_mint_sixPerWallet() public {
        _mint(alice, 4);
        _mint(bob, 2); // alice sends it, so it counts against alice
        assertEq(boys.mintedBy(alice), 6);
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        boys.mint(alice, 1);
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        boys.mint(bob, 7);
        _mintFrom(bob, bob, 6); // bob's own allowance is untouched
    }

    /// A contract can't buy the sale in one transaction: the limit follows the transaction sender.
    function test_mint_contractCantBypassTheLimit() public {
        vm.warp(boys.publicStart()); // the public sale
        BulkMinter bulk = new BulkMinter();
        vm.deal(alice, 10 ether);
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        bulk.mintMany(boys, 2);
        vm.prank(alice, alice);
        bulk.mintMany(boys, 1);
        assertEq(boys.totalMinted(), 6);
    }

    function test_mint_soldOut() public {
        _sellOut();
        assertEq(boys.totalMinted(), 512);
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.SoldOut.selector);
        boys.mint(alice, 1);
    }

    function test_mint_intoASeal_isSealed() public {
        Seal seal = _aliceSeal();
        vm.expectEmit(address(boys));
        emit QuantumBoys.Sealed(1, address(seal));
        _mint(address(seal), 1);
        assertTrue(boys.isSealed(1));
    }

    // ------------------------------------------------------------ money

    /// Minting is free: a sellout brings in no ETH, and nothing is owed to anyone.
    function test_sellout_bringsInNoEth() public {
        _sellOut();
        assertEq(address(boys).balance, 0);
        assertEq(address(treasury).balance, 0);
        vm.expectRevert(QuantumBoys.NothingToWithdraw.selector);
        boys.withdraw();
    }

    /// ETH forced in (it has no receive function, but selfdestruct or a block reward can still
    /// add some) can only go to the treasury, and anyone can send it there.
    function test_withdraw_strayEth_anyoneCanCall_onlyToTreasury() public {
        _mint(alice, 2);
        vm.deal(address(boys), 0.03 ether);
        vm.prank(bob);
        boys.withdraw();
        assertEq(address(treasury).balance, 0.03 ether);
        vm.expectRevert(QuantumBoys.NothingToWithdraw.selector);
        boys.withdraw();
    }

    // ------------------------------------------------------------ reveal

    function test_reveal_afterTheSale() public {
        _mint(alice, 3);
        vm.expectRevert(QuantumBoys.SaleNotOver.selector);
        boys.startReveal();
        vm.warp(mintEnd);
        boys.startReveal();
        uint256 b = boys.revealBlock();
        assertEq(b, block.number + boys.REVEAL_DELAY());
        vm.expectRevert(QuantumBoys.RevealPending.selector);
        boys.startReveal();
        vm.roll(b);
        vm.expectRevert(QuantumBoys.TooEarly.selector);
        boys.reveal();
        vm.roll(b + 1);
        vm.setBlockhash(b, keccak256("future block"));
        vm.expectEmit(address(boys));
        emit IERC4906.BatchMetadataUpdate(1, 512);
        boys.reveal();
        bytes32 seed = boys.revealSeed();
        assertTrue(seed != 0);
        assertTrue(renderer.comboOf(1, seed) != renderer.comboOf(2, seed));
        assertEq(boys.revealSeed(), keccak256(abi.encode(keccak256("future block"), address(boys))));
        vm.expectRevert(QuantumBoys.AlreadyRevealed.selector);
        boys.reveal();
        vm.expectRevert(QuantumBoys.AlreadyRevealed.selector);
        boys.startReveal();
    }

    function test_reveal_soldOutDoesntWaitForMintEnd() public {
        _sellOut();
        _reveal();
        assertTrue(boys.revealSeed() != 0);
    }

    function test_reveal_missedWindowCanBeRescheduled() public {
        vm.warp(mintEnd);
        boys.startReveal();
        uint256 b = boys.revealBlock();
        vm.roll(b + 257);
        vm.expectRevert(QuantumBoys.RevealMissed.selector);
        boys.reveal();
        boys.startReveal();
        assertEq(boys.revealBlock(), b + 257 + boys.REVEAL_DELAY());
    }

    /// QB-16: Ethereum names the proposers of the next 64 slots in advance. The reveal block must be
    /// further out than that, so whoever schedules it can't choose who makes it; and close enough
    /// that its hash is still readable (256 blocks) when the reveal is late.
    function test_reveal_scheduledPastTheProposersKnownInAdvance() public view {
        assertGt(boys.REVEAL_DELAY(), 64);
        assertLt(boys.REVEAL_DELAY(), 128);
    }

    // ------------------------------------------------------------ sealed Boys only move by the Seal

    function test_offerAccepted_insideOneSignedAction() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        vm.prank(bob);
        uint256 offerId = market.offer{value: 1 ether}(1);

        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(market), true)));
        calls[1] = Seal.Call(address(market), 0, abi.encodeCall(OfferMarket.accept, (offerId)));
        _exec(seal, alicePk, calls);

        assertEq(boys.ownerOf(1), bob);
        assertEq(address(seal).balance, 1 ether);
        assertFalse(boys.isApprovedForAll(address(seal), address(market)), "the approval is gone");
    }

    /// The core fix (audit #1): an approval a Seal gives can't be used once its action is over.
    function test_sealApproval_diesWithTheAction() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 2);
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(market), true))));
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.approve, (address(market), 2))));
        assertFalse(boys.isApprovedForAll(address(seal), address(market)));
        assertEq(boys.getApproved(2), address(0));
        vm.expectRevert();
        market.sweep(address(seal), bob, 1);
        vm.expectRevert();
        market.sweep(address(seal), bob, 2);
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// Even later in the same transaction, after the Seal's action returns, the approval is dead.
    function test_sealApproval_notUsableLaterInTheSameTransaction() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        SameTxAbuser abuser = new SameTxAbuser();
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(market), true)));
        Queued memory q = _queue(seal, alicePk, calls);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        vm.expectRevert();
        abuser.run(seal, q.calls, q.terms, q.nonce, market, 1);
        assertEq(boys.ownerOf(1), address(seal));
    }

    function test_approvalsGivenBeforeSealing_dontCarryIn() public {
        Seal seal = _aliceSeal();
        _mint(alice, 2);
        vm.startPrank(alice);
        boys.approve(bob, 1);
        boys.setApprovalForAll(address(market), true);
        boys.transferFrom(alice, address(seal), 1);
        boys.transferFrom(alice, address(seal), 2);
        vm.stopPrank();
        vm.prank(bob);
        vm.expectRevert();
        boys.transferFrom(address(seal), bob, 1);
        vm.expectRevert();
        market.sweep(address(seal), bob, 2);
    }

    function test_onlyTheSealCanApproveItsBoys() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721InvalidApprover.selector, alice));
        boys.approve(bob, 1);
    }

    function test_unsealedBoys_haveNormalApprovals() public {
        _mint(alice, 1);
        vm.prank(alice);
        boys.setApprovalForAll(address(market), true);
        assertTrue(boys.isApprovedForAll(alice, address(market)));
        market.sweep(alice, bob, 1);
        assertEq(boys.ownerOf(1), bob);
    }

    // ------------------------------------------------------------ built-in listings

    /// Audit run 2, QB-5: a buyer's contract runs code when the Boy arrives. It used to be able to
    /// call withdraw() there and send the price to the treasury, leaving the seller an IOU the
    /// contract couldn't pay. Now the seller is paid (or owed, with the money kept) first, and
    /// withdraw and claimProceeds can't be entered from inside buy.
    function test_buy_buyersCodeCantSendThePriceToTheTreasury() public {
        _mint(alice, 2); // free: the contract holds nothing
        blindNow = boys.revealSeed() == 0;
        vm.prank(alice);
        boys.list(1, 1 ether, vm.getBlockTimestamp() + 1 days, blindNow);
        ReenteringBuyer buyer = new ReenteringBuyer(boys);
        uint256 aliceBefore = alice.balance;
        uint256 treasuryBefore = address(treasury).balance;
        buyer.buy{value: 1 ether}(1, false);
        assertEq(boys.ownerOf(1), address(buyer));
        assertEq(alice.balance - aliceBefore, 0.9 ether, "the seller is paid the price less the 10% fee");
        assertEq(address(boys.royaltySplitter()).balance, 0.1 ether, "the fee is at the splitter");
        assertEq(address(treasury).balance, treasuryBefore, "the treasury gets nothing straight from a listing");
        assertEq(buyer.withdrawError(), QuantumBoys.Reentrant.selector);
        assertEq(buyer.claimError(), QuantumBoys.Reentrant.selector);
        assertEq(address(boys).balance, boys.proceedsOwed());

        // A seller that can't take ETH is owed the price, and the money stays there for it.
        EthRefuser refuser = new EthRefuser();
        _mint(address(refuser), 1); // Boy 3
        refuser.list(boys, 3, 1 ether);
        new ReenteringBuyer(boys).buy{value: 1 ether}(3, false);
        assertEq(boys.proceedsOf(address(refuser)), 0.9 ether);
        assertEq(address(boys).balance, 0.9 ether);
        vm.expectRevert(QuantumBoys.NothingToWithdraw.selector);
        boys.withdraw();

        // A buyer that insists on the sweep can't buy at all.
        blindNow = boys.revealSeed() == 0;
        vm.prank(alice);
        boys.list(2, 1 ether, vm.getBlockTimestamp() + 1 days, blindNow);
        ReenteringBuyer insisting = new ReenteringBuyer(boys);
        vm.expectRevert(QuantumBoys.Reentrant.selector);
        insisting.buy{value: 1 ether}(2, true);
    }

    /// Audit run 2, QB-17: a price set before the reveal was set blind. Once the reveal is
    /// scheduled, a few blocks before anyone can work out which art each Boy gets, such a listing
    /// can't be bought; nothing can be listed until the reveal; listings made after it work.
    function test_listing_blindListingsEndWhenTheRevealIsScheduled() public {
        _mint(alice, 2);
        blindNow = boys.revealSeed() == 0;
        vm.prank(alice);
        boys.list(1, 0.02 ether, vm.getBlockTimestamp() + 1 days, blindNow);
        (,,,, bool blind) = boys.listings(1);
        assertTrue(blind);
        _sellOut();
        boys.startReveal();
        vm.deal(bob, 1 ether);
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.ListingExpired.selector);
        boys.buy{value: 0.02 ether}(1, bob);
        blindNow = boys.revealSeed() == 0;
        vm.prank(alice);
        vm.expectRevert(QuantumBoys.RevealPending.selector);
        boys.list(2, 0.02 ether, vm.getBlockTimestamp() + 1 days, blindNow);

        uint256 b = boys.revealBlock();
        vm.roll(b + 1);
        vm.setBlockhash(b, keccak256("reveal block"));
        boys.reveal();
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.ListingExpired.selector);
        boys.buy{value: 0.02 ether}(1, bob);
        blindNow = boys.revealSeed() == 0;
        vm.prank(alice);
        boys.list(1, 0.05 ether, vm.getBlockTimestamp() + 1 days, blindNow);
        (,,,, blind) = boys.listings(1);
        assertFalse(blind);
        vm.prank(bob);
        boys.buy{value: 0.05 ether}(1, bob);
        assertEq(boys.ownerOf(1), bob);
    }

    function test_listing_sealedBoySoldStraightIntoBuyersSeal() public {
        Seal seal = _aliceSeal();
        Seal bobSeal = _sealFor(bytes("bob falcon"), bytes("bob backup"));
        _mint(address(seal), 1);
        uint256 expiry = vm.getBlockTimestamp() + 7 days; // the listing order itself waits 3 days in the box
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (1, 0.5 ether, expiry, boys.revealSeed() == 0))));
        (address seller, uint96 price,,,) = boys.listings(1);
        assertEq(seller, address(seal));
        assertEq(price, 0.5 ether);

        vm.prank(bob);
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.buy{value: 0.4 ether}(1, address(bobSeal));
        vm.prank(bob);
        boys.buy{value: 0.5 ether}(1, address(bobSeal));
        assertEq(boys.ownerOf(1), address(bobSeal));
        assertTrue(boys.isSealed(1));
        assertEq(address(seal).balance, 0.45 ether); // 0.5 less the 10% fee
        assertEq(address(boys.royaltySplitter()).balance, 0.05 ether);
        (seller,,,,) = boys.listings(1);
        assertEq(seller, address(0));
    }

    /// A Seal's listing is paused while its verifier is frozen, and dies when the Seal changes a
    /// key, so listings a forger made before a freeze can't be filled later.
    function test_listing_sealListingsFollowTheSealsKeys() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 2);
        uint256 expiry = vm.getBlockTimestamp() + 60 days;
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (1, 0.5 ether, expiry, boys.revealSeed() == 0))));
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (2, 0.5 ether, expiry, boys.revealSeed() == 0))));
        _freeze(address(falcon));
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.ListingPaused.selector);
        boys.buy{value: 0.5 ether}(1, bob);

        // recover onto a new verifier: the old listings are dead, not revived
        MockPQVerifier fixed_ = new MockPQVerifier("fixed falcon");
        _listAndWait(address(fixed_), FALCON);
        Seal.Key memory none;
        Seal.Key memory nm = _key(address(fixed_), alicePk);
        seal.startRecovery(nm, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, 0)));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(alicePk, _possession(seal, address(fixed_), alicePk), "", "");
        assertTrue(seal.isProtected());
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.ListingExpired.selector);
        boys.buy{value: 0.5 ether}(2, bob);
    }

    function test_listing_rules() public {
        _mint(alice, 2);
        uint256 expiry = vm.getBlockTimestamp() + 1 days;
        blindNow = boys.revealSeed() == 0;
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.NotOwner.selector);
        boys.list(1, 1 ether, expiry, blindNow);
        vm.startPrank(alice);
        blindNow = boys.revealSeed() == 0;
        vm.expectRevert(QuantumBoys.BadPrice.selector);
        boys.list(1, 0, expiry, blindNow);
        blindNow = boys.revealSeed() == 0;
        vm.expectRevert(QuantumBoys.BadExpiry.selector);
        boys.list(1, 1 ether, vm.getBlockTimestamp(), blindNow);
        boys.list(1, 1 ether, expiry, boys.revealSeed() == 0);
        boys.list(2, 1 ether, expiry, boys.revealSeed() == 0);
        // moving the Boy ends its listing
        boys.transferFrom(alice, bob, 2);
        vm.stopPrank();
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.NotListed.selector);
        boys.buy{value: 1 ether}(2, bob);
        // only the seller can cancel
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.NotOwner.selector);
        boys.cancelListing(1);
        // a changed price doesn't fill an order sent at the old price
        blindNow = boys.revealSeed() == 0;
        vm.prank(alice);
        boys.list(1, 2 ether, expiry, blindNow);
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.buy{value: 1 ether}(1, bob);
        // expiry
        vm.warp(expiry + 1);
        vm.prank(bob);
        vm.expectRevert(QuantumBoys.ListingExpired.selector);
        boys.buy{value: 2 ether}(1, bob);
        vm.prank(alice);
        boys.cancelListing(1);
        vm.expectRevert(QuantumBoys.NotListed.selector);
        boys.buy{value: 2 ether}(1, bob);
    }

    function test_listing_sellerThatRefusesEth_getsProceedsLater() public {
        EthRefuser seller = new EthRefuser();
        _mint(address(seller), 1);
        _mint(alice, 1);
        seller.list(boys, 1, 1 ether);
        vm.prank(bob);
        boys.buy{value: 1 ether}(1, bob);
        assertEq(boys.proceedsOf(address(seller)), 0.9 ether);
        assertEq(boys.proceedsOwed(), 0.9 ether);
        // the seller's proceeds can't be withdrawn to the treasury
        vm.expectRevert(QuantumBoys.NothingToWithdraw.selector);
        boys.withdraw();
        assertEq(address(boys).balance, 0.9 ether);
        vm.expectRevert(QuantumBoys.PayFailed.selector);
        seller.claim(boys);
    }

    // ------------------------------------------------------------ sealed state and metadata

    function test_isSealed_followsTheHolderAndTheVerifier() public {
        Seal seal = _aliceSeal();
        _mint(alice, 1);
        assertFalse(boys.isSealed(1));
        vm.prank(alice);
        boys.transferFrom(alice, address(seal), 1);
        assertTrue(boys.isSealed(1));
        _freeze(address(falcon));
        assertFalse(boys.isSealed(1), "a frozen verifier no longer counts as sealed");
        // ...but the Boy still only moves by the Seal's own action
        vm.prank(alice);
        vm.expectRevert();
        boys.transferFrom(address(seal), alice, 1);
    }

    function test_sealAndUnsealEvents() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q = _queue(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1))));
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        vm.expectEmit(address(boys));
        emit QuantumBoys.Unsealed(1, address(seal));
        vm.expectEmit(address(boys));
        emit IERC4906.MetadataUpdate(1);
        _run(seal, q);
        assertEq(boys.ownerOf(1), alice);
        assertFalse(boys.isSealed(1));
    }

    function test_tokenURI_changesWithState() public {
        Seal seal = _aliceSeal();
        _mint(alice, 1);
        string memory dormant = boys.tokenURI(1);
        vm.prank(alice);
        boys.transferFrom(alice, address(seal), 1);
        string memory sealed_ = boys.tokenURI(1);
        assertTrue(keccak256(bytes(dormant)) != keccak256(bytes(sealed_)));
        vm.warp(mintEnd);
        _reveal();
        string memory revealed = boys.tokenURI(1);
        assertTrue(keccak256(bytes(revealed)) != keccak256(bytes(sealed_)));
        assertEq(revealed, renderer.tokenURI(1, boys.revealSeed(), true));
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721NonexistentToken.selector, 2));
        boys.tokenURI(2);
    }

    function test_interfacesAndRefresh() public {
        assertTrue(boys.supportsInterface(0x49064906));
        assertTrue(boys.supportsInterface(type(IERC721).interfaceId));
        vm.expectEmit(address(boys));
        emit IERC4906.BatchMetadataUpdate(1, 512);
        boys.refreshMetadata();
    }
}
