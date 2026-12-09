// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "./Base.t.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";

/// The free mint in three phases (owner's decision, 2026-12-08): the allowlist hour (1 each), the
/// overflow hour (allowlist only, up to 2 each in all), then the public sale, until 6 per wallet over the
/// whole sale, for everyone. Allowlist: alice and bob (Base).
contract MintPhasesTest is Base {
    address carol = makeAddr("carol"); // not on the allowlist

    function _al(address wallet, address to, uint256 n) internal {
        vm.prank(wallet, wallet);
        boys.allowlistMint(to, n, _allowProof(wallet));
    }

    function _pub(address wallet, uint256 n) internal {
        vm.prank(wallet, wallet);
        boys.mint(wallet, n);
    }

    function test_free_settings() public view {
        assertEq(boys.PRICE(), 0);
        assertEq(boys.MAX_PER_WALLET(), 6);
        assertEq(boys.publicStart(), mintStart + 2 hours);
        assertEq(boys.allowlistRoot(), allowlistRoot);
    }

    function test_beforeStart_nothing() public {
        vm.expectRevert(QuantumBoys.NotStarted.selector);
        _al(alice, alice, 1);
        vm.expectRevert(QuantumBoys.NotStarted.selector);
        _pub(carol, 1);
        assertEq(boys.capFor(alice), 0);
    }

    function test_firstHour_allowlistOnly_oneEach() public {
        vm.warp(mintStart);
        vm.expectRevert(QuantumBoys.AllowlistOnly.selector);
        _pub(carol, 1);
        vm.expectRevert(QuantumBoys.AllowlistOnly.selector);
        _pub(alice, 1); // the public mint is closed even for allowlisted wallets

        vm.prank(carol, carol);
        vm.expectRevert(QuantumBoys.NotOnAllowlist.selector);
        boys.allowlistMint(carol, 1, _allowProof(alice)); // someone else's proof doesn't work

        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _al(alice, alice, 2);
        _al(alice, alice, 1);
        assertEq(boys.ownerOf(1), alice);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _al(alice, alice, 1);
    }

    function test_overflowHour_oneMore() public {
        vm.warp(mintStart);
        _al(alice, alice, 1);
        vm.warp(mintStart + 1 hours);
        vm.expectRevert(QuantumBoys.AllowlistOnly.selector);
        _pub(carol, 1);
        _al(alice, alice, 1);
        assertEq(boys.mintedBy(alice), 2);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _al(alice, alice, 1);
    }

    /// Missed the first hour: the overflow hour allows both (owner's decision, 2026-12-09).
    function test_overflowHour_skippedFirstHour_getsTwo() public {
        vm.warp(mintStart + 1 hours);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _al(bob, bob, 3);
        _al(bob, bob, 2);
        assertEq(boys.mintedBy(bob), 2);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _al(bob, bob, 1);
        // and 4 more in the public sale, 6 in all
        vm.warp(boys.publicStart());
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _pub(bob, 5);
        _pub(bob, 4);
        assertEq(boys.mintedBy(bob), 6);
    }

    function test_public_sixInAll_forEveryone() public {
        vm.warp(mintStart);
        _al(alice, alice, 1);
        vm.warp(mintStart + 1 hours);
        _al(alice, alice, 1);
        vm.warp(boys.publicStart());
        // alice: 4 more, 6 in all
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _pub(alice, 5);
        _pub(alice, 4);
        assertEq(boys.mintedBy(alice), 6);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _al(alice, alice, 1); // the allowlist path counts the same
        // carol, not on the allowlist: all 6 in public
        _pub(carol, 6);
        vm.expectRevert(QuantumBoys.WalletLimit.selector);
        _pub(carol, 1);
        // bob, on the list but minted nothing early: 6 too, through either path
        _al(bob, bob, 2);
        _pub(bob, 4);
        assertEq(boys.mintedBy(bob), 6);
    }

    function test_paymentRefused() public {
        vm.warp(boys.publicStart());
        vm.deal(carol, 1 ether);
        vm.prank(carol, carol);
        vm.expectRevert(QuantumBoys.WrongPayment.selector);
        boys.mint{value: 1}(carol, 1);
    }

    function test_afterEnd_closed() public {
        vm.warp(mintEnd);
        vm.expectRevert(QuantumBoys.SaleOver.selector);
        _pub(carol, 1);
        vm.expectRevert(QuantumBoys.SaleOver.selector);
        _al(alice, alice, 1);
        assertEq(boys.capFor(carol), 0);
    }

    /// Allowlisted alice mints her first-hour Boy straight into her Seal: it arrives sealed.
    function test_allowlist_mintIntoSeal() public {
        address seal = address(_aliceSeal());
        vm.warp(mintStart);
        _al(alice, seal, 1);
        assertEq(boys.ownerOf(1), seal);
        assertTrue(boys.isSealed(1));
    }

    function test_noAllowlist_firstTwoHoursClosed() public {
        uint256 s = vm.getBlockTimestamp() + 1 days;
        QuantumBoys b = new QuantumBoys(factory, renderer, payable(address(treasury)), artist, s, s + 7 days, bytes32(0));
        vm.warp(s);
        vm.prank(alice, alice);
        vm.expectRevert(QuantumBoys.NotOnAllowlist.selector);
        b.allowlistMint(alice, 1, _allowProof(alice));
        vm.warp(b.publicStart());
        vm.prank(alice, alice);
        b.mint(alice, 6);
    }

    function test_setup_needsAPublicSale() public {
        vm.expectRevert(QuantumBoys.BadSetup.selector);
        new QuantumBoys(factory, renderer, payable(address(treasury)), artist, mintStart, mintStart + 2 hours, allowlistRoot);
        new QuantumBoys(factory, renderer, payable(address(treasury)), artist, mintStart, mintStart + 2 hours + 1, allowlistRoot);
    }

    function test_capFor_followsThePhases() public {
        vm.warp(mintStart);
        assertEq(boys.capFor(alice), 1);
        _al(alice, alice, 1);
        vm.warp(mintStart + 1 hours);
        assertEq(boys.capFor(alice), 2);
        assertEq(boys.capFor(bob), 2); // missed the first hour: both now
        vm.warp(boys.publicStart());
        assertEq(boys.capFor(carol), 6);
    }

    /// Random mints at random times, through either path, by alice (on the list) and carol (not):
    /// never more than 1 in the first hour, 2 by the end of the second, 6 in all; nothing outside the sale.
    function testFuzz_limitsAlwaysHold(uint256 seed) public {
        uint256 firstHour;
        uint256 secondHour;
        for (uint256 i; i < 24; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            vm.warp(mintStart - 10 minutes + (r % (mintEnd - mintStart + 20 minutes)));
            address who = r & 1 == 0 ? alice : carol;
            uint256 n = 1 + ((r >> 8) % 3);
            uint256 before = boys.mintedBy(who);
            bool viaList = (r >> 16) & 1 == 0;
            vm.prank(who, who);
            bool ok;
            if (viaList) {
                try boys.allowlistMint(who, n, _allowProof(who)) {
                    ok = true;
                } catch {}
            } else {
                try boys.mint(who, n) {
                    ok = true;
                } catch {}
            }
            if (!ok) continue;
            uint256 t = vm.getBlockTimestamp();
            assertTrue(t >= mintStart && t < mintEnd, "only during the sale");
            if (t < boys.publicStart()) {
                assertEq(who, alice, "only the allowlist before the public sale");
                assertTrue(viaList);
                if (t < mintStart + 1 hours) firstHour += n;
                else secondHour += n;
            }
            assertEq(boys.mintedBy(who), before + n);
        }
        assertLe(firstHour, 1);
        assertLe(firstHour + secondHour, 2);
        assertLe(boys.mintedBy(alice), 6);
        assertLe(boys.mintedBy(carol), 6);
    }

    /// The root script/allowlist.mjs prints for alice and bob is the root the contract checks.
    function test_allowlistScript_sameRoot() public view {
        assertEq(allowlistRoot, ALICE_BOB_ROOT_FROM_SCRIPT);
    }

    bytes32 constant ALICE_BOB_ROOT_FROM_SCRIPT = 0x4b9db4b0e70210cc5a11199f2e6188c33e063cf9fa517c7632f540c49bc9985b;
}
