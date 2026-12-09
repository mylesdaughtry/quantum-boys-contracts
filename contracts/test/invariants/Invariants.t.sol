// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Test} from "forge-std/Test.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {PQVerify} from "../../src/seal/PQVerify.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {RoyaltySplitter} from "../../src/RoyaltySplitter.sol";
import {MockPQVerifier} from "../mocks/MockPQVerifier.sol";
import {ReenteringBuyer} from "../mocks/ReenteringBuyer.sol";
import {OfferMarket, SameTxAbuser} from "../QuantumBoys.t.sol";

/// Drives random sequences of mints, sealing, offers, listings, withdrawals, attacks,
/// and the box: main-key orders queued and run, alarms sounded and lifted.
contract Handler is Test {
    QuantumBoys public boys;
    MockPQVerifier public falcon;
    MockPQVerifier public slh;
    OfferMarket public market;
    SameTxAbuser public abuser;

    Seal[] public seals;
    bytes[] public sealPk;
    bytes[] public sealBackupPk;
    address[] public wallets;

    /// A main-key order in the box, as the handler queued it.
    struct Pending {
        Seal seal;
        bytes runCall; // abi-encoded Seal.run(calls, terms, nonce)
        bytes32 id;
        uint256 queuedAt;
        uint64 epoch; // the Seal's epoch when it was queued
    }

    Pending[] internal _pending;

    uint256 public ghostIllegalMoves; // sealed Boys that left a Seal without that Seal's own action
    uint256 public ghostBoxBreaks; // orders that ran early, during a lockdown, or after an alarm
    uint256 public ghostOrdersRun;
    uint256 public ghostOrdersQueued;
    uint256 public ghostRunsRefusedEarly; // tried before the 3 days were up
    uint256 public ghostRunsRefusedDead; // tried after an alarm, during a lockdown, or after a key change
    uint256 public ghostRunsRefusedOther; // expired, or already gone
    uint256 public ghostAttacks; // attempts to move a sealed Boy without its Seal's action
    uint256 public ghostStartTreasury;
    uint256 public ghostFees; // the 10% of every price paid in the built-in market
    uint256 public ghostFeesPaidOut; // what split() has paid out, to both
    uint256 public ghostFeesToTreasury; // the treasury's part of that
    uint256 public ghostSplits;
    mapping(address seal => uint256) public lastNonce;
    mapping(address seal => uint256) public lastRuns;

    constructor(
        QuantumBoys boys_,
        MockPQVerifier falcon_,
        MockPQVerifier slh_,
        Seal[] memory seals_,
        bytes[] memory pks,
        bytes[] memory backupPks
    ) {
        boys = boys_;
        falcon = falcon_;
        slh = slh_;
        market = new OfferMarket(boys_);
        abuser = new SameTxAbuser();
        for (uint256 i; i < seals_.length; ++i) {
            seals.push(seals_[i]);
            sealPk.push(pks[i]);
            sealBackupPk.push(backupPks[i]);
        }
        for (uint256 i; i < 60; ++i) {
            wallets.push(address(uint160(0xC0DE_0000 + i)));
        }
        ghostStartTreasury = address(boys.treasury()).balance;
    }

    // ------------------------------------------------------------ helpers

    function _seal(uint256 s) internal view returns (Seal, bytes memory) {
        uint256 i = s % seals.length;
        return (seals[i], sealPk[i]);
    }

    /// An instant action with both keys.
    function _both(Seal seal, Seal.Call[] memory calls) internal returns (bool ok) {
        (bytes memory pk, bytes memory bpk) = _pksOf(seal);
        Seal.Terms memory terms = Seal.Terms(block.timestamp + 1 hours, 0, address(0), 0);
        bytes32 d = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory ms = falcon.sign(pk, PQVerify.message(d));
        bytes memory bs = slh.sign(bpk, PQVerify.message(d));
        try seal.executeWithBoth(calls, terms, pk, ms, bpk, bs) {
            ok = true;
        } catch {}
        _track(seal);
    }

    /// A main-key order into the box.
    function _queue(Seal seal, Seal.Call[] memory calls, uint256 life) internal returns (bool ok, bytes memory runCall) {
        (bytes memory pk,) = _pksOf(seal);
        Seal.Terms memory terms = Seal.Terms(block.timestamp + seal.orderDelay() + life, 0, address(0), 0);
        uint256 n = seal.nonce();
        bytes memory sig = falcon.sign(pk, PQVerify.message(seal.executeDigest(calls, terms, n)));
        try seal.queue(calls, terms, pk, sig) returns (bytes32 id) {
            ok = true;
            ghostOrdersQueued++;
            runCall = abi.encodeCall(Seal.run, (calls, terms, n));
            _pending.push(Pending(seal, runCall, id, block.timestamp, seal.epoch()));
        } catch {}
        _track(seal);
    }

    function _track(Seal seal) internal {
        lastNonce[address(seal)] = seal.nonce();
        lastRuns[address(seal)] = seal.runs();
    }

    function _one(address target, bytes memory data) internal pure returns (Seal.Call[] memory c) {
        c = new Seal.Call[](1);
        c[0] = Seal.Call(target, 0, data);
    }

    function _someId(uint256 seed) internal view returns (uint256 id, bool ok) {
        uint256 n = boys.totalMinted();
        if (n == 0) return (0, false);
        return (seed % n + 1, true);
    }

    function _isSealAddr(address a) internal view returns (bool) {
        return SealFactory(address(boys.sealFactory())).isSeal(a);
    }

    // ------------------------------------------------------------ actions

    function mint(uint256 walletSeed, uint256 toSeed, uint256 qty) external {
        if (block.timestamp >= boys.mintEnd()) return;
        address w = wallets[walletSeed % wallets.length];
        qty = bound(qty, 1, 7); // up to one past the cap of 6
        address to = toSeed % 2 == 0 ? w : address(seals[toSeed % seals.length]);
        uint256 cost = boys.PRICE() * qty;
        vm.deal(w, cost);
        vm.prank(w, w);
        try boys.mint{value: cost}(to, qty) {} catch {}
    }

    function sealIt(uint256 idSeed, uint256 sealSeed) external {
        (uint256 id, bool ok) = _someId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (_isSealAddr(owner)) return;
        (Seal seal,) = _seal(sealSeed);
        vm.prank(owner);
        boys.transferFrom(owner, address(seal), id);
    }

    function unseal(uint256 idSeed, uint256 toSeed) external {
        (uint256 id, bool ok) = _someId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!_isSealAddr(owner)) return;
        address to = wallets[toSeed % wallets.length];
        _both(Seal(payable(owner)), _one(address(boys), abi.encodeCall(IERC721.transferFrom, (owner, to, id))));
    }

    function acceptOffer(uint256 idSeed, uint256 buyerSeed, uint96 price) external {
        (uint256 id, bool ok) = _someId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!_isSealAddr(owner)) return;
        address buyer = wallets[buyerSeed % wallets.length];
        uint256 p = bound(price, 1, 5 ether);
        vm.deal(buyer, p);
        vm.prank(buyer);
        uint256 offerId = market.offer{value: p}(id);
        Seal seal = Seal(payable(owner));
        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(market), true)));
        calls[1] = Seal.Call(address(market), 0, abi.encodeCall(OfferMarket.accept, (offerId)));
        _both(seal, calls);
    }

    function listAndBuy(uint256 idSeed, uint256 buyerSeed, uint96 price) external {
        (uint256 id, bool ok) = _someId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!_isSealAddr(owner)) return;
        Seal seal = Seal(payable(owner));
        uint256 p = bound(price, 1, 5 ether);
        if (!_both(seal, _one(address(boys), abi.encodeCall(QuantumBoys.list, (id, p, block.timestamp + 1 days, boys.revealSeed() == 0))))) return;
        if (buyerSeed % 3 == 0) {
            // a buyer contract that tries to send the price to the treasury when the Boy arrives
            ReenteringBuyer rb = new ReenteringBuyer(boys);
            vm.deal(address(this), address(this).balance + p);
            rb.buy{value: p}(id, false);
            ghostFees += p / 10;
            return;
        }
        address buyer = wallets[buyerSeed % wallets.length];
        vm.deal(buyer, p);
        vm.prank(buyer);
        boys.buy{value: p}(id, buyer);
        ghostFees += p / 10;
    }

    /// Anyone pays out the fees.
    function split() external {
        RoyaltySplitter s = boys.royaltySplitter();
        uint256 held = address(s).balance;
        uint256 t0 = address(boys.treasury()).balance;
        try s.split() {
            ghostFeesPaidOut += held;
            ghostFeesToTreasury += address(boys.treasury()).balance - t0;
            ++ghostSplits;
        } catch {}
    }

    /// Every way an outsider might move a sealed Boy without the Seal's own action.
    function attack(uint256 idSeed, uint256 how) external {
        (uint256 id, bool ok) = _someId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!_isSealAddr(owner)) return;
        address attacker = wallets[0];
        ghostAttacks++;
        how %= 4;
        if (how == 0) {
            vm.prank(attacker);
            try boys.transferFrom(owner, attacker, id) {} catch {}
        } else if (how == 1) {
            try market.sweep(owner, attacker, id) {} catch {}
        } else if (how == 2) {
            vm.prank(attacker);
            try boys.approve(attacker, id) {} catch {}
            vm.prank(attacker);
            try boys.transferFrom(owner, attacker, id) {} catch {}
        } else {
            // the Seal queues an approval; whoever runs it tries to use it after the action returns
            Seal seal = Seal(payable(owner));
            Seal.Call[] memory calls = _one(address(boys), abi.encodeCall(IERC721.setApprovalForAll, (address(market), true)));
            (bool queued, bytes memory runCall) = _queue(seal, calls, 1 hours);
            if (queued) {
                _pending.pop(); // run here, through the abuser, not by runOrder
                vm.warp(block.timestamp + seal.orderDelay());
                (, Seal.Terms memory terms, uint256 n) = abi.decode(_args(runCall), (Seal.Call[], Seal.Terms, uint256));
                try abuser.run(seal, calls, terms, n, market, id) {} catch {}
                _track(seal);
            }
        }
        if (boys.ownerOf(id) != owner) ghostIllegalMoves++;
    }

    // ------------------------------------------------------------ the box

    /// The main key queues a move of a sealed Boy out of its Seal.
    function queueMove(uint256 idSeed, uint256 toSeed, uint256 life) external {
        (uint256 id, bool ok) = _someId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!_isSealAddr(owner)) return;
        address to = wallets[toSeed % wallets.length];
        _queue(Seal(payable(owner)), _one(address(boys), abi.encodeCall(IERC721.transferFrom, (owner, to, id))), bound(life, 1, 3 days));
    }

    /// Someone tries to run a queued order, ready or not.
    function runOrder(uint256 seed) external {
        if (_pending.length == 0) return;
        uint256 i = seed % _pending.length;
        Pending memory p = _pending[i];
        bool lockedBefore = p.seal.locked();
        uint64 epochBefore = p.seal.epoch();
        (bool ok,) = address(p.seal).call(p.runCall);
        if (ok) {
            ghostOrdersRun++;
            if (block.timestamp < p.queuedAt + p.seal.orderDelay() || lockedBefore || epochBefore != p.epoch) {
                ghostBoxBreaks++;
            }
        } else if (block.timestamp < p.queuedAt + p.seal.orderDelay()) {
            ghostRunsRefusedEarly++;
        } else if (lockedBefore || epochBefore != p.epoch) {
            ghostRunsRefusedDead++;
        } else {
            ghostRunsRefusedOther++;
        }
        if (ok || p.seal.orders(p.id).readyAt == 0 || epochBefore != p.epoch) {
            _pending[i] = _pending[_pending.length - 1];
            _pending.pop();
        }
        _track(p.seal);
    }

    /// The backup key sounds the alarm.
    function lockdown(uint256 sealSeed) external {
        (Seal seal,) = _seal(sealSeed);
        if (seal.lockedDown()) return; // it sounds once (QB-6)
        (, bytes memory bpk) = _pksOf(seal);
        seal.lockdown(bpk, slh.sign(bpk, PQVerify.message(seal.lockdownDigest())));
    }

    /// Both keys lift it.
    function endLockdown(uint256 sealSeed) external {
        (Seal seal,) = _seal(sealSeed);
        if (!seal.lockedDown()) return;
        _both(seal, _one(address(seal), abi.encodeCall(Seal.endLockdown, ())));
    }

    function pendingCount() external view returns (uint256) {
        return _pending.length;
    }

    function _args(bytes memory call_) internal pure returns (bytes memory a) {
        a = new bytes(call_.length - 4);
        for (uint256 i; i < a.length; ++i) {
            a[i] = call_[i + 4];
        }
    }

    function withdraw() external {
        try boys.withdraw() {} catch {}
    }

    function warp(uint256 secs) external {
        vm.warp(block.timestamp + bound(secs, 1, 2 days));
    }

    function _pksOf(Seal seal) internal view returns (bytes memory, bytes memory) {
        for (uint256 i; i < seals.length; ++i) {
            if (address(seals[i]) == address(seal)) return (sealPk[i], sealBackupPk[i]);
        }
        revert("unknown seal");
    }

    function sealCount() external view returns (uint256) {
        return seals.length;
    }
}

/// The set-up and the five properties, shared by the invariant suite below and by MonteCarlo.t.sol.
abstract contract InvariantsBase is Base {
    Handler handler;
    Seal[] sealList;
    bytes[] sealPks;
    bytes[] sealBackupPks;

    function setUp() public virtual override {
        super.setUp();
        for (uint256 i; i < 4; ++i) {
            sealPks.push(abi.encodePacked("holder key ", vm.toString(i)));
            sealBackupPks.push(abi.encodePacked("holder backup ", vm.toString(i)));
            sealList.push(_sealFor(sealPks[i], sealBackupPks[i]));
        }
        vm.warp(boys.publicStart()); // the public sale
        handler = _newHandler();
    }

    function _newHandler() internal returns (Handler) {
        return new Handler(boys, falcon, slh, sealList, sealPks, sealBackupPks);
    }

    /// All of the sale money is in the treasury or waiting in the contract for it (the treasury's
    /// half of the fees aside).
    function _saleMoneyIsExact() internal view {
        uint256 treasuryGot = address(treasury).balance - handler.ghostStartTreasury() - handler.ghostFeesToTreasury();
        uint256 waiting = address(boys).balance - boys.proceedsOwed();
        assertEq(treasuryGot + waiting, boys.PRICE() * boys.totalMinted());
    }

    /// Every fee is at the splitter or paid out, half to the artist and the rest to the treasury.
    function _feesAreExact() internal view {
        assertEq(address(boys.royaltySplitter()).balance + handler.ghostFeesPaidOut(), handler.ghostFees());
        assertEq(artist.balance + handler.ghostFeesToTreasury(), handler.ghostFeesPaidOut());
        assertLe(artist.balance, handler.ghostFeesToTreasury());
        assertLe(handler.ghostFeesToTreasury() - artist.balance, handler.ghostSplits()); // an odd wei, per payout
    }

    /// A Boy in a Seal never leaves except by that Seal's own signed action.
    function _sealedBoysOnlyMoveByTheirSeal() internal view {
        assertEq(handler.ghostIllegalMoves(), 0);
    }

    /// No main-key order ever ran before its 3 days, during a lockdown, or after an alarm.
    function _theBoxHolds() internal view {
        assertEq(handler.ghostBoxBreaks(), 0);
    }

    function _sealsStaySealsAndCountersOnlyGrow() internal view {
        for (uint256 i; i < sealList.length; ++i) {
            assertTrue(factory.isSeal(address(sealList[i])));
            assertGe(sealList[i].nonce(), handler.lastNonce(address(sealList[i])));
            assertGe(sealList[i].runs(), handler.lastRuns(address(sealList[i])));
        }
    }

    function _supplyAndWalletLimits() internal view {
        assertLe(boys.totalMinted(), boys.MAX_SUPPLY());
        for (uint256 i; i < 60; ++i) {
            assertLe(boys.mintedBy(address(uint160(0xC0DE_0000 + i))), boys.MAX_PER_WALLET());
        }
    }
}

contract InvariantsTest is InvariantsBase {
    function setUp() public override {
        super.setUp();
        targetContract(address(handler));
    }

    function invariant_saleMoneyIsExact() public view {
        _saleMoneyIsExact();
    }

    function invariant_feesAreExact() public view {
        _feesAreExact();
    }

    function invariant_sealedBoysOnlyMoveByTheirSeal() public view {
        _sealedBoysOnlyMoveByTheirSeal();
    }

    function invariant_theBoxHolds() public view {
        _theBoxHolds();
    }

    function invariant_sealsStaySealsAndCountersOnlyGrow() public view {
        _sealsStaySealsAndCountersOnlyGrow();
    }

    function invariant_supplyAndWalletLimits() public view {
        _supplyAndWalletLimits();
    }
}
