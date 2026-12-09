// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {AlwaysTrueVerifier, MockPQVerifier} from "./mocks/MockPQVerifier.sol";
import {OfferMarket} from "./QuantumBoys.t.sol";

/// Paid in a Seal's second action. While it runs, the Seal is executing again, so it tries to use
/// the operator approval the Seal gave in its first action.
contract SweepingPayee {
    OfferMarket market;
    address to;
    uint256 id;
    bool public swept;

    function arm(OfferMarket m, address t, uint256 i) external {
        market = m;
        to = t;
        id = i;
    }

    receive() external payable {
        try market.sweep(msg.sender, to, id) {
            swept = true;
        } catch {}
    }
}

/// Approved for one Boy in a Seal's first action; called in its second, it tries to take that Boy.
contract TokenGrabber {
    IERC721 boys;
    address to;
    uint256 id;
    bool public grabbed;

    function arm(IERC721 b, address t, uint256 i) external {
        boys = b;
        to = t;
        id = i;
    }

    receive() external payable {
        try boys.transferFrom(msg.sender, to, id) {
            grabbed = true;
        } catch {}
    }
}

/// Runs two of a Seal's queued orders in one transaction, as anyone could.
contract Bundler {
    function run(
        Seal seal,
        Seal.Call[] calldata c1,
        Seal.Terms calldata t1,
        uint256 n1,
        Seal.Call[] calldata c2,
        Seal.Terms calldata t2,
        uint256 n2
    ) external {
        seal.run(c1, t1, n1);
        seal.run(c2, t2, n2);
    }
}

/// The independent review of v2 (2026-12-04). Its proofs, which passed against v2 as reviewed,
/// are kept in audit/v2-review/. Each test here is that attack, now refused, plus the legitimate
/// path it must not break.
contract ReviewV2Test is Base {
    address thief = makeAddr("thief");

    // ------------------------------------------------------------ 1 (medium)
    // executeWithBoth ignored the registry even when both keys used one algorithm, so a frozen
    // verifier still authorized everything through it.

    /// Falcon's verifier is proved broken, the holder recovers onto SLH-DSA, so both keys are on
    /// SLH-DSA. Then SLH-DSA is frozen too: two forgeries no longer move anything.
    function test_review1_bothKeysOnOneFrozenAlgorithm_cantAct() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);

        _freeze(address(falcon));
        bytes memory slhMainPk = bytes("alice post-break slh main key");
        Seal.Key memory nm = _key(address(slh), slhMainPk);
        Seal.Key memory none;
        seal.startRecovery(nm, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, 0)));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(slhMainPk, _possession(seal, address(slh), slhMainPk), "", "");
        assertEq(_mainVerifier(seal), address(slh));
        assertEq(_backupVerifier(seal), address(slh));

        // while SLH-DSA is trusted, both keys together still work
        _execBoth(seal, slhMainPk, aliceBackupPk, _call(address(boys), 0, abi.encodeCall(IERC721.approve, (bob, 1))));

        _freeze(address(slh));
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1)));
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory s1 = _sign(address(slh), slhMainPk, d);
        bytes memory s2 = _sign(address(slh), aliceBackupPk, d);
        vm.prank(thief);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, terms, slhMainPk, s1, aliceBackupPk, s2);
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// A Seal made with both keys on the launch SLH-DSA verifier from the start: once that
    /// verifier is proved broken, two forgeries move nothing.
    function test_review1_bothKeysOnOneVerifierFromTheStart_freezeStopsIt() public {
        _mint(alice, 1);
        Seal.Key memory main = _key(address(slh), bytes("k1"));
        Seal.Key memory backup = _key(address(slh), bytes("k2"));
        bytes32 d = factory.createDigest(main, backup, WAIT);
        Seal seal = Seal(
            payable(factory.createSeal(main, bytes("k1"), _sign(address(slh), bytes("k1"), d), backup, bytes("k2"), _sign(address(slh), bytes("k2"), d), WAIT))
        );
        vm.prank(alice);
        boys.transferFrom(alice, address(seal), 1);

        _freeze(address(slh));
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1)));
        Seal.Terms memory terms = _terms(0);
        bytes32 bd = seal.executeWithBothDigest(calls, terms, 0);
        bytes memory s1 = _sign(address(slh), bytes("k1"), bd);
        bytes memory s2 = _sign(address(slh), bytes("k2"), bd);
        vm.prank(thief);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, terms, bytes("k1"), s1, bytes("k2"), s2);
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// Same algorithm, two verifiers, one of them frozen. Both keys together are refused: the
    /// frozen half can be forged, so the other key alone would count as both (audit run 3, QB-24).
    /// The backup key (still trusted) gets the holder out by recovery.
    function test_review1_sameAlgorithm_oneVerifierFrozen_bothKeysRefused() public {
        MockPQVerifier slh2 = new MockPQVerifier("slh-dsa 2");
        _listAndWait(address(slh2), SLH);
        bytes memory mainPk = bytes("main on slh 2");
        Seal seal = _aliceSeal();
        // the holder moves the main key onto the second SLH-DSA verifier (both keys, at once)
        Seal.Key memory nm = _key(address(slh2), mainPk);
        _execBoth(seal, alicePk, aliceBackupPk, _call(address(seal), 0, abi.encodeCall(Seal.setMain, (nm, mainPk, _possession(seal, address(slh2), mainPk)))));
        assertEq(_mainVerifier(seal), address(slh2));
        vm.deal(address(seal), 1 ether);
        _freeze(address(slh2));
        Seal.Call[] memory pay = _call(bob, 0.1 ether, "");
        Seal.Terms memory t = _terms(0);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(pay, t, mainPk, hex"00", aliceBackupPk, hex"00");
        bytes memory newPk = bytes("main on falcon again");
        _recoverOnto(seal, aliceBackupPk, address(falcon), newPk);
        _execBoth(seal, newPk, aliceBackupPk, pay);
        assertEq(address(seal).balance, 0.9 ether);
    }

    // ------------------------------------------------------------ 2 (low)
    // A freeze before createSeal locked Boys sent to the Seal's address for good.

    function test_review2_freezeBeforeCreate_holderStillGetsOut() public {
        bytes memory pk = bytes("carol falcon");
        bytes memory bpk = bytes("carol slh");
        Seal.Key memory main = _key(address(falcon), pk);
        Seal.Key memory backup = _key(address(slh), bpk);
        address predicted = factory.sealAddress(main, backup);
        _mint(predicted, 3);
        bytes32 d = factory.createDigest(main, backup, WAIT);
        bytes memory ms = _sign(address(falcon), pk, d);
        bytes memory bs = _sign(address(slh), bpk, d);

        _freeze(address(falcon));
        assertEq(factory.sealAddress(main, backup), predicted, "the address still resolves");
        Seal seal = Seal(payable(factory.createSeal(main, pk, ms, backup, bpk, bs, WAIT)));
        assertEq(address(seal), predicted);
        assertFalse(boys.isSealed(1), "on a frozen verifier it doesn't count as sealed");

        // the main key alone can't act...
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 1)));
        Seal.Terms memory terms = _terms(0);
        bytes memory sig = _signExec(seal, pk, calls, terms);
        vm.expectRevert(Seal.Untrusted.selector);
        seal.queue(calls, terms, pk, sig);
        // ...nor both keys at once (the Falcon half can be forged now; audit run 3, QB-24)...
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, terms, pk, sig, bpk, sig);
        // ...but the backup key's recovery onto a sound verifier gets the Boys out
        MockPQVerifier repaired = new MockPQVerifier("a fixed falcon verifier");
        _listAndWait(address(repaired), FALCON);
        bytes memory newPk = bytes("carol after the break");
        _recoverOnto(seal, bpk, address(repaired), newPk);
        _execBoth(seal, newPk, bpk, calls);
        assertEq(boys.ownerOf(1), bob);
    }

    /// New Seals start on launch verifiers only: anyone can list a verifier, so a listing (even
    /// past its wait) reaches nobody. A launch verifier proved broken since still counts, so Boys
    /// sent ahead to a Seal's address can be rescued. The backup must still be SLH-DSA.
    function test_review2_createNeedsLaunchVerifiers() public {
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        MockPQVerifier listed = new MockPQVerifier("listed later");
        _listAndWait(address(listed), SLH);
        assertTrue(registry.isTrusted(address(listed)));
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.sealAddress(_key(address(listed), alicePk), backup);
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.sealAddress(main, _key(address(listed), aliceBackupPk));

        _freeze(address(falcon));
        factory.sealAddress(main, backup); // still resolves
        vm.expectRevert(SealFactory.Untrusted.selector); // a Falcon verifier is still not SLH-DSA
        factory.sealAddress(main, _key(address(falcon), aliceBackupPk));
    }

    // ------------------------------------------------------------ 3 (low)
    // An approval from one signed action came back in a later action of the same Seal in the same
    // transaction.

    function test_review3_approvalDiesWithItsAction_evenInTheSameTransaction() public {
        OfferMarket market = new OfferMarket(boys);
        Seal seal = _aliceSeal();
        _mint(address(seal), 2);
        vm.deal(address(seal), 1 ether);

        vm.prank(bob);
        uint256 offerId = market.offer{value: 1 ether}(1);
        Seal.Call[] memory c1 = new Seal.Call[](2);
        c1[0] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.setApprovalForAll, (address(market), true)));
        c1[1] = Seal.Call(address(market), 0, abi.encodeCall(OfferMarket.accept, (offerId)));
        Queued memory q1 = _queue(seal, alicePk, c1);

        SweepingPayee payee = new SweepingPayee();
        payee.arm(market, thief, 2);
        Queued memory q2 = _queue(seal, alicePk, _call(address(payee), 0.01 ether, ""));

        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        new Bundler().run(seal, q1.calls, q1.terms, q1.nonce, q2.calls, q2.terms, q2.nonce);
        assertEq(boys.ownerOf(1), bob, "the approval worked inside its own action");
        assertFalse(payee.swept(), "and was dead in the next one");
        assertEq(boys.ownerOf(2), address(seal));
        assertEq(address(payee).balance, 0.01 ether, "the second action itself still ran");
    }

    /// A single-Boy approval dies the same way.
    function test_review3_tokenApprovalDiesWithItsAction() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        TokenGrabber grabber = new TokenGrabber();
        grabber.arm(boys, thief, 1);
        // action 1 approves the grabber for Boy 1 (and does nothing else with it)
        Queued memory q1 = _queue(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.approve, (address(grabber), 1))));
        // action 2 calls the grabber, which tries the transfer
        Queued memory q2 = _queue(seal, alicePk, _call(address(grabber), 0, ""));
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        new Bundler().run(seal, q1.calls, q1.terms, q1.nonce, q2.calls, q2.terms, q2.nonce);
        assertFalse(grabber.grabbed());
        assertEq(boys.ownerOf(1), address(seal));

        // the same approval used inside its own action still works
        Seal.Call[] memory c3 = new Seal.Call[](2);
        c3[0] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.approve, (address(grabber), 1)));
        c3[1] = Seal.Call(address(grabber), 0, "");
        _exec(seal, alicePk, c3);
        assertTrue(grabber.grabbed());
        assertEq(boys.ownerOf(1), thief);
    }

    // ------------------------------------------------------------ 4 (info)
    // Seals minting through one relayer shared the relayer's 10-Boy cap.

    function test_review4_sealsThroughOneRelayer_eachHaveTheirOwnCap() public {
        Seal a = _aliceSeal();
        bytes memory bobPk = bytes("bob falcon");
        Seal b = _sealFor(bobPk, bytes("bob backup"));
        vm.deal(address(a), 1 ether);
        vm.deal(address(b), 1 ether);
        vm.warp(boys.publicStart()); // the public sale
        uint256 cap = boys.MAX_PER_WALLET();

        Queued memory qa = _queue(a, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.mint, (address(a), cap))));
        Queued memory qb = _queue(b, bobPk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.mint, (address(b), cap))));
        vm.warp(vm.getBlockTimestamp() + a.orderDelay());
        vm.prank(relayer, relayer);
        _run(a, qa);
        vm.prank(relayer, relayer);
        _run(b, qb);

        assertEq(boys.balanceOf(address(a)), cap);
        assertEq(boys.balanceOf(address(b)), cap);
        assertEq(boys.mintedBy(address(a)), cap);
        assertEq(boys.mintedBy(address(b)), cap);
        assertEq(boys.mintedBy(relayer), 0, "the relayer's own cap is untouched");

        // and each Seal's cap still holds
        Queued memory more = _queue(a, alicePk, _call(address(boys), 0, abi.encodeCall(QuantumBoys.mint, (address(a), 1))));
        vm.warp(vm.getBlockTimestamp() + a.orderDelay());
        assertTrue(vm.getBlockTimestamp() <= mintEnd, "still inside the mint window");
        vm.prank(relayer, relayer);
        vm.expectRevert(
            abi.encodeWithSelector(Seal.CallFailed.selector, 0, abi.encodeWithSelector(QuantumBoys.WalletLimit.selector))
        );
        _run(a, more);
    }
}
