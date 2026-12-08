// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {RoyaltySplitter} from "../../src/RoyaltySplitter.sol";
import {ReenteringBuyer} from "../mocks/ReenteringBuyer.sol";

interface IWETH is IERC20 {
    function deposit() external payable;
}

/// Adversarial red-team of the Seal wallet, run against a mainnet fork (block.chainid == 1, the
/// forked block's base fee, real WETH at its mainnet address). Each test is one attempt to move or
/// steal a Boy, drain ETH, or misdirect the fee, and asserts the attempt fails (the system holds),
/// so each also guards against a regression that would re-open the hole.
///
/// It deploys the whole system fresh onto the fork with the Base harness (mock verifiers, so the
/// Seal/box/recovery logic is exercised without needing a real Falcon/SLH-DSA signer — a "broken"
/// verifier is modelled by the mock accepting anyone who knows the public key). The real Falcon and
/// SLH-DSA adapters have their own vector tests (FalconVerifier.t.sol, SlhDsaVerifier.t.sol,
/// SlhDsaEndToEnd.t.sol); the crypto cores are vendored and out of scope (KNOWN-STATE A8).
///
///   forge test --match-path 'test/fork/RedTeam.t.sol' -vv
contract RedTeam is Base {
    address constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    address thief = makeAddr("thief");
    address buyer = makeAddr("buyer");

    function setUp() public override {
        string memory rpc = vm.envOr("QB_FORK_RPC", string("https://ethereum-rpc.publicnode.com"));
        uint256 pinned = vm.envOr("QB_FORK_BLOCK", uint256(26586600));
        if (pinned == 0) vm.createSelectFork(rpc);
        else vm.createSelectFork(rpc, pinned);
        require(block.chainid == 1, "not a mainnet fork");
        super.setUp();
    }

    // -------------------------------------------------------------- the box

    /// Attempt: run a queued main-key order before its wait is up.
    /// Expected: refused (OrderNotReady); the box cannot be short-circuited.
    function test_attempt_runOrderEarly_refused() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q =
            _queue(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1))));
        // one second before it is ready
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay() - 1);
        vm.expectRevert(Seal.OrderNotReady.selector);
        seal.run(q.calls, q.terms, q.nonce);
        assertEq(boys.ownerOf(1), address(seal), "Boy did not move");
    }

    /// Attempt: act at once with the main key alone by presenting an ERC-1271 signature (a permit /
    /// off-chain order) signed only by the main key.
    /// Expected: isValidSignature rejects it; ERC-1271 needs BOTH keys, so it is no way around the box.
    function test_attempt_erc1271_mainKeyAlone_rejected() public {
        Seal seal = _aliceSeal();
        bytes32 hash = keccak256("an off-chain order");
        bytes32 digest = seal.erc1271Digest(hash);
        bytes memory mainSig = _sign(address(falcon), alicePk, digest);
        bytes memory backupSig = _sign(address(slh), aliceBackupPk, digest);

        // main key alone (junk backup) -> rejected
        bytes memory onlyMain = abi.encode(alicePk, mainSig, aliceBackupPk, bytes("junk"));
        assertEq(seal.isValidSignature(hash, onlyMain), bytes4(0xffffffff), "main-key-alone must be rejected");

        // both keys -> accepted (shows the rejection above is about the missing backup, not the digest)
        bytes memory both = abi.encode(alicePk, mainSig, aliceBackupPk, backupSig);
        assertEq(seal.isValidSignature(hash, both), bytes4(0x1626ba7e), "both keys should validate");
    }

    /// Attempt: replay a main-key order after the Seal's epoch moved (here, the backup key sounded
    /// the alarm).
    /// Expected: the order is orphaned -- its id binds the old epoch, so run() recomputes a
    /// different id and finds nothing (NoOrder). A key change or alarm kills every waiting order.
    function test_attempt_replayAcrossEpoch_refused() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Queued memory q =
            _queue(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1))));

        // the backup key sounds the alarm: epoch++, every waiting order dies
        seal.lockdown(aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.lockdownDigest()));

        vm.warp(vm.getBlockTimestamp() + seal.orderDelay() + 1);
        vm.expectRevert(Seal.NoOrder.selector);
        seal.run(q.calls, q.terms, q.nonce);
        assertEq(boys.ownerOf(1), address(seal), "Boy did not move");
    }

    // -------------------------------------------------------------- money / reentrancy

    /// Attempt: a buyer whose onERC721Received callback re-enters to sweep the sale price to the
    /// treasury (withdraw) or to claim proceeds (QB-5).
    /// Expected: the shared money lock blocks the re-entry; the seller keeps the 90%, the treasury
    /// gets nothing extra, the fee is exactly 10%.
    function test_attempt_hostileBuyerReentersBuy_blocked() public {
        Seal seller = _aliceSeal();
        _mint(address(seller), 1);
        uint256 price = 1 ether;
        // the Seal lists its Boy (a both-keys action: instant)
        _execBoth(seller, alicePk, aliceBackupPk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.list, (1, price, block.timestamp + 1 days))));

        uint256 treasuryBefore = address(treasury).balance;
        uint256 splitterBefore = address(boys.royaltySplitter()).balance;

        ReenteringBuyer rb = new ReenteringBuyer(boys);
        vm.deal(address(this), price);
        rb.buy{value: price}(1, false);

        assertEq(boys.ownerOf(1), address(rb), "buyer got the Boy");
        // the re-entrant withdraw was refused with the money lock
        assertEq(rb.withdrawError(), QuantumBoys.Reentrant.selector, "withdraw re-entry must be blocked");
        // fee exactly 10%, held at the splitter; seller's 90% is at the Seal (it can take ETH)
        assertEq(address(boys.royaltySplitter()).balance - splitterBefore, price / 10, "fee is 10%");
        assertEq(address(seller).balance, (price * 9) / 10, "seller got 90%");
        // the treasury did not receive the seller's money
        assertEq(address(treasury).balance, treasuryBefore, "treasury untouched by the sale price");
    }

    /// Attempt: a seller that refuses ETH, to break the accounting or strand the price in a way
    /// withdraw() could sweep to the treasury.
    /// Expected: the sale still completes, the Boy is delivered, and the seller's 90% is set aside in
    /// proceedsOf (never counted as treasury money).
    function test_attempt_sellerRefusesEth_priceSetAside() public {
        RejectingSeller seller = new RejectingSeller(boys);
        _mint(address(seller), 1); // sends PRICE of mint money into the contract, bound for the treasury
        uint256 price = 1 ether;
        uint256 owed = (price * 9) / 10;
        seller.doList(1, price, block.timestamp + 1 days);

        uint256 treasuryBefore = address(treasury).balance;
        vm.deal(buyer, price);
        vm.prank(buyer);
        boys.buy{value: price}(1, buyer);

        assertEq(boys.ownerOf(1), buyer, "Boy delivered");
        assertEq(boys.proceedsOf(address(seller)), owed, "seller's 90% set aside");
        assertEq(boys.proceedsOwed(), owed, "accounted as owed, not treasury money");

        // withdraw moves ONLY the mint money to the treasury, never the seller's set-aside 90%
        boys.withdraw();
        assertEq(address(treasury).balance - treasuryBefore, boys.PRICE(), "treasury got only the mint money");
        assertEq(address(boys).balance, owed, "the seller's owed proceeds stay in the contract");
        assertEq(boys.proceedsOwed(), owed, "still owed to the seller after withdraw");
    }

    // -------------------------------------------------------------- recovery / alarm / freeze

    /// Attempt: a thief who copied the backup key sounds the alarm and starts a recovery onto their
    /// own keys. The owner still holds BOTH keys.
    /// Expected: one both-keys action (setBackup) cancels the recovery, ends the alarm and replaces
    /// the backup; the thief's recovery and alarm are dead and they can no longer act.
    function test_attempt_backupThiefTakeover_bothKeysWin() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);

        // thief (has the backup key) sounds the alarm and starts a takeover
        vm.prank(thief);
        seal.lockdown(aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.lockdownDigest()));
        assertTrue(seal.locked(), "alarm is up");

        Seal.Key memory thiefMain = _key(address(falcon), bytes("thief falcon key"));
        Seal.Key memory none;
        vm.prank(thief);
        seal.startRecovery(
            thiefMain, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(thiefMain, none, seal.recoveryId()))
        );
        assertTrue(seal.pendingRecovery().readyAt != 0, "thief's recovery is pending");

        // owner answers with both keys: replace the backup (cancels recovery, ends the alarm)
        bytes memory newBackupPk = bytes("alice NEW backup key");
        Seal.Key memory newBackup = _key(address(slh), newBackupPk);
        bytes memory pop = _possession(seal, address(slh), newBackupPk);
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.setBackup, (newBackup, newBackupPk, pop))));

        assertFalse(seal.lockedDown(), "alarm ended");
        assertEq(seal.pendingRecovery().readyAt, 0, "recovery cancelled");
        (, bytes32 bh) = seal.backup();
        assertEq(bh, keccak256(newBackupPk), "backup replaced");

        // the thief can no longer finish the (deleted) recovery, nor re-arm with the old backup key.
        // (Signature/possession args are computed BEFORE expectRevert: they make a view call to the
        // mock verifier, which must not be what expectRevert matches.)
        vm.warp(vm.getBlockTimestamp() + seal.RECOVERY_DELAY() + 1);
        bytes memory thiefPop = _possession(seal, address(falcon), bytes("thief falcon key"));
        vm.prank(thief);
        vm.expectRevert(Seal.NoRecovery.selector);
        seal.finishRecovery(bytes("thief falcon key"), thiefPop, "", "");

        bytes memory staleAlarmSig = _sign(address(slh), aliceBackupPk, seal.lockdownDigest());
        vm.prank(thief);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.lockdown(aliceBackupPk, staleAlarmSig);

        assertEq(boys.ownerOf(1), address(seal), "owner keeps the Boy");
        assertTrue(boys.isSealed(1), "still sealed");
    }

    // (freeze-escape attempt lives in RedTeamFreeze below: freezing needs the registry's
    //  commit->+32 blocks->prove flow, whose second vm.roll deadlocks against the local anvil fork
    //  harness -- a Foundry/anvil infra artifact, not a contract issue. It is chain-agnostic, so it
    //  runs non-forked there, like the existing BrokenVerifier.t.sol / Seal.t.sol freeze tests.)

    // -------------------------------------------------------------- the fee splitter

    /// Attempt: misdirect the EIP-2981 royalty. A marketplace pays the royalty in real WETH to the
    /// splitter; anyone pays it out.
    /// Expected: royaltyInfo names the splitter and 10%; splitToken sends exactly half to the artist
    /// and the rest (half + odd wei) to the treasury, and nowhere else. (Real mainnet WETH.)
    function test_attempt_wethRoyaltyMisdirect_splitsHalfAndHalf() public {
        RoyaltySplitter splitter = boys.royaltySplitter();
        uint256 salePrice = 1 ether;

        (address receiver, uint256 royalty) = boys.royaltyInfo(1, salePrice);
        assertEq(receiver, address(splitter), "royalty receiver is the splitter");
        assertEq(royalty, salePrice / 10, "royalty is 10%");

        // a marketplace wraps ETH and pays the royalty to the splitter in WETH
        IWETH weth = IWETH(WETH);
        vm.deal(address(this), royalty);
        weth.deposit{value: royalty}();
        weth.transfer(address(splitter), royalty);
        assertEq(weth.balanceOf(address(splitter)), royalty);

        uint256 tBefore = weth.balanceOf(address(treasury));
        uint256 aBefore = weth.balanceOf(artist);
        splitter.splitToken(weth);

        uint256 toArtist = weth.balanceOf(artist) - aBefore;
        uint256 toTreasury = weth.balanceOf(address(treasury)) - tBefore;
        assertEq(toArtist, royalty / 2, "artist got half");
        assertEq(toTreasury, royalty - royalty / 2, "treasury got the rest");
        assertEq(toArtist + toTreasury, royalty, "nothing went elsewhere");
        assertEq(weth.balanceOf(address(splitter)), 0, "splitter drained to the two fixed addresses");
    }

    /// Attempt: drain or cross-split the splitter by paying it a malicious token whose transfer
    /// re-enters splitToken.
    /// Expected: the splitter's lock blocks the re-entry; each side still gets exactly its half and
    /// nothing is double-paid.
    function test_attempt_maliciousTokenReenters_blocked() public {
        RoyaltySplitter splitter = boys.royaltySplitter();
        ReentrantToken tok = new ReentrantToken(splitter);
        tok.mintTo(address(splitter), 100);

        splitter.splitToken(IERC20(address(tok)));

        assertTrue(tok.reentryBlocked(), "re-entry into splitToken must be blocked");
        assertEq(tok.balanceOf(artist), 50, "artist got half");
        assertEq(tok.balanceOf(address(treasury)), 50, "treasury got half");
        assertEq(tok.balanceOf(address(splitter)), 0, "nothing double-paid or stuck");
    }

    // -------------------------------------------------------------- CREATE2 / factory

    /// Attempt: create (claim) the Seal at an address someone else's keys define, by submitting
    /// their public keys with signatures the attacker made up.
    /// Expected: refused (BadSignature) -- creating a Seal needs a valid signature from each key, so
    /// an attacker without the private keys cannot occupy a counterfactual address. (With the mock
    /// verifier, knowing a public key is enough to sign; against the real Falcon/SLH-DSA verifiers it
    /// is not -- see SlhDsaEndToEnd.t.sol. This test shows the signature gate itself.)
    function test_attempt_claimCounterfactualSeal_needsValidSignatures() public {
        Seal.Key memory main = _key(address(falcon), bytes("victim falcon key"));
        Seal.Key memory backup = _key(address(slh), bytes("victim slh-dsa key"));
        uint64 wait = 7 days;
        address predicted = factory.sealAddress(main, backup);
        bytes32 digest = factory.createDigest(main, backup, wait);

        // attacker submits the victim's public keys but bogus signatures
        vm.prank(thief);
        vm.expectRevert(SealFactory.BadSignature.selector);
        factory.createSeal(main, bytes("victim falcon key"), bytes("not a signature"), backup, bytes("victim slh-dsa key"), bytes("nope"), wait);

        // a different key-pair yields a different address: no grinding onto the victim's address
        Seal.Key memory other = _key(address(falcon), bytes("attacker falcon key"));
        assertTrue(factory.sealAddress(other, backup) != predicted, "address binds to both keys");
        // sanity: the victim's own (mock-valid) signatures would create exactly the predicted address
        address made = factory.createSeal(
            main,
            bytes("victim falcon key"),
            _sign(address(falcon), bytes("victim falcon key"), digest),
            backup,
            bytes("victim slh-dsa key"),
            _sign(address(slh), bytes("victim slh-dsa key"), digest),
            wait
        );
        assertEq(made, predicted, "the Seal lands only at the address its keys define");
    }
}

/// The freeze-escape break attempt. Runs on Foundry's local chain (not the fork) because freezing a
/// verifier uses the registry's commit -> wait PROOF_DELAY (32) blocks -> prove flow, and that second
/// block advance deadlocks against the local anvil fork harness (a Foundry/anvil infra artifact: the
/// forked break attempts in RedTeam advance blocks only once, in setUp). Freezing is chain-agnostic,
/// so this is faithful; the existing BrokenVerifier.t.sol / Seal.t.sol cover it too.
contract RedTeamFreeze is Base {
    /// Attempt: freeze the main (Falcon) verifier (a canary proof) and see whether it traps the
    /// holder's Boy.
    /// Expected: the main key alone is dead (Untrusted), but both keys on different algorithms
    /// escape regardless of the registry, so the holder is never trapped.
    function test_attempt_freezeMainVerifier_bothKeysStillEscape() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);

        _freeze(address(falcon));
        assertFalse(registry.isTrusted(address(falcon)), "main verifier frozen");

        // main key alone cannot even queue
        Seal.Call[] memory move = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1)));
        Seal.Terms memory terms = _terms(0);
        bytes memory sig = _sign(address(falcon), alicePk, seal.executeDigest(move, terms, seal.nonce()));
        vm.expectRevert(Seal.Untrusted.selector);
        seal.queue(move, terms, alicePk, sig);

        // both keys (Falcon + SLH-DSA, different algorithms) still move it out
        _execBoth(seal, alicePk, aliceBackupPk, move);
        assertEq(boys.ownerOf(1), alice, "escaped with both keys");
    }
}

/// A Boy owner that lists at a fixed price but refuses to take ETH, so buy() must set the price
/// aside in proceedsOf rather than lose it or mis-route it.
contract RejectingSeller is IERC721Receiver {
    QuantumBoys public immutable boys;

    constructor(QuantumBoys boys_) {
        boys = boys_;
    }

    function doList(uint256 id, uint256 price, uint256 expiry) external {
        boys.list(id, price, expiry);
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    receive() external payable {
        revert("no ETH");
    }
}

/// A token whose transfer re-enters the splitter, to test the splitter's lock.
contract ReentrantToken {
    RoyaltySplitter public immutable splitter;
    mapping(address => uint256) public balanceOf;
    bool public reentryBlocked;

    constructor(RoyaltySplitter splitter_) {
        splitter = splitter_;
    }

    function mintTo(address a, uint256 v) external {
        balanceOf[a] += v;
    }

    function transfer(address to, uint256 v) external returns (bool) {
        // try to re-enter the payout while it holds the lock
        try splitter.splitToken(IERC20(address(this))) {}
        catch {
            reentryBlocked = true;
        }
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
        return true;
    }
}
