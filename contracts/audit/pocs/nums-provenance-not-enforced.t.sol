// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";
import {Vectors} from "canary-test/Vectors.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";

/// PoC for "nums-provenance-not-enforced".
///
/// The canary constructor accepts any on-curve point, and canary/script/Deploy.s.sol only checks
/// rung_keys.json against itself (label string, rung-4 address field). So a rung_keys.json whose
/// rung 1 x/y were swapped for a point with a known key (here OpenSSL vector v[0], whose key is
/// printed in canary/test/Vectors.sol) deploys a canary whose key someone holds. The same goes
/// for a canary built from the test points that Base.t.sol uses.
///
/// (A companion check run in a clone: with exactly that edit to canary/rung_keys.json,
/// `forge script script/Deploy.s.sol` succeeds and all 27 canary tests still pass.)
///
/// The canaries below are built with `new QuantumBoysCanary(...)` directly, so this PoC stops
/// passing once the constructor checks that every point really comes from the phrase.
contract NumsProvenancePoC is Base {
    string constant LABEL = "Quantum Boys Canary v1"; // what Deploy.s.sol checks the JSON label against
    uint16[4] SHARES = [uint16(4000), 3500, 2000, 500]; // same as Deploy.s.sol

    address keyHolder = makeAddr("rung 1 key holder");

    /// What Deploy.s.sol would build from a rung_keys.json whose rung 1 x/y were replaced by
    /// OpenSSL vector v[0], label and rung-4 address left untouched.
    function _tamperedPoints() internal pure returns (uint256[2][4] memory pts, uint256 knownKey) {
        pts = Vectors.nums();
        Vectors.Vector memory v0 = Vectors.all()[0];
        assert(v0.rung == 1);
        pts[0] = [v0.x, v0.y];
        knownKey = v0.key;
    }

    function _sellOutTo(QuantumBoys b) internal {
        vm.warp(mintStart);
        for (uint256 left = b.MAX_SUPPLY(); left > 0;) {
            uint256 n = left > 10 ? 10 : left;
            vm.deal(alice, 1 ether);
            vm.prank(alice);
            b.mint{value: b.PRICE() * n}(alice, n);
            left -= n;
        }
    }

    // ------------------------------------------------------------ 1. tampered rung 1

    function test_tamperedRung1_passesDeployChecks_keyHolderFiresAlarmAndTakesBounty() public {
        (uint256[2][4] memory pts, uint256 knownKey) = _tamperedPoints();

        // The constructor accepts it, and both Deploy.s.sol checks still hold: the label is
        // untouched and rung 4 still matches the JSON's (and Vectors') own address field.
        QuantumBoysCanary c = new QuantumBoysCanary(pts, SHARES);
        assertEq(c.rung4Address(), Vectors.NUMS_RUNG4_ADDRESS);
        assertTrue(c.isKey(1, knownKey), "rung 1 key is public");

        // Boys wired to it; a sellout funds it with exactly 1 ETH.
        QuantumBoys b = new QuantumBoys(factory, address(c), renderer, treasury, mintStart);
        _sellOutTo(b);
        b.withdraw();
        assertEq(address(c).balance, 1 ether);
        assertEq(c.rungInfo(1).bounty, 0.4 ether);
        bytes32 art1Before = keccak256(bytes(b.tokenURI(1)));
        bytes32 art512Before = keccak256(bytes(b.tokenURI(512)));

        // The key holder "breaks" secp160k1 whenever they like.
        vm.prank(keyHolder);
        c.commit(c.commitmentFor(1, knownKey, keyHolder));
        vm.roll(vm.getBlockNumber() + 1);
        c.reveal(1, knownKey, keyHolder);

        // False public alarm, permanently on every Boy.
        assertEq(c.fallenMask(), 1);
        assertTrue(keccak256(bytes(b.tokenURI(1))) != art1Before, "Boy #1 art changed");
        assertTrue(keccak256(bytes(b.tokenURI(512))) != art512Before, "Boy #512 art changed");

        // And the bounty goes to the key holder.
        vm.warp(vm.getBlockTimestamp() + c.CONTEST_PERIOD());
        c.payout(1);
        assertEq(keyHolder.balance, 0.4 ether);
    }

    // ------------------------------------------------------------ 2. canary built from test points

    function test_testPointsCanary_deploys_allRungsFall_canaryMoneyToTreasury() public {
        // Exactly what Base.t.sol builds: one OpenSSL vector per rung, all keys public.
        uint256[2][4] memory pts;
        uint256[5] memory keys;
        Vectors.Vector[] memory v = Vectors.all();
        for (uint256 i; i < v.length; ++i) {
            if (keys[v[i].rung] == 0) {
                keys[v[i].rung] = v[i].key;
                pts[v[i].rung - 1] = [v[i].x, v[i].y];
            }
        }
        QuantumBoysCanary c = new QuantumBoysCanary(pts, SHARES); // deploys cleanly
        QuantumBoys b = new QuantumBoys(factory, address(c), renderer, treasury, mintStart);

        // Half the sale funds the canary normally.
        vm.warp(mintStart);
        for (uint256 i; i < 26; ++i) {
            vm.deal(alice, 1 ether);
            vm.prank(alice);
            b.mint{value: b.PRICE() * 10}(alice, 10);
        }
        b.withdraw();
        uint256 canaryFunds = address(c).balance;
        assertEq(canaryFunds, 260 * b.CANARY_CUT());

        // Whoever has the test keys knocks every rung down at once and collects every bounty.
        for (uint256 rung = 1; rung <= 4; ++rung) {
            vm.prank(keyHolder);
            c.commit(c.commitmentFor(rung, keys[rung], keyHolder));
        }
        vm.roll(vm.getBlockNumber() + 1);
        for (uint256 rung = 1; rung <= 4; ++rung) {
            c.reveal(rung, keys[rung], keyHolder);
        }
        assertEq(c.fallenMask(), 0xF);
        vm.warp(vm.getBlockTimestamp() + c.CONTEST_PERIOD());
        for (uint256 rung = 1; rung <= 4; ++rung) {
            c.payout(rung);
        }
        assertEq(keyHolder.balance, canaryFunds, "key holder took the whole canary");

        // The rest of the sale: the canary is "closed", so its cut goes to the treasury.
        uint256 treasuryBefore = treasury.balance;
        for (uint256 left = 252; left > 0;) {
            uint256 n = left > 10 ? 10 : left;
            vm.deal(alice, 1 ether);
            vm.prank(alice);
            b.mint{value: b.PRICE() * n}(alice, n);
            left -= n;
        }
        b.withdraw();
        assertEq(treasury.balance - treasuryBefore, 252 * b.PRICE(), "treasury got the canary cut too");
        assertEq(address(c).balance, 0);
    }

    // ------------------------------------------------------------ 3. positive control

    /// The derivation can be checked on-chain, cheaply: the real points pass, the tampered and
    /// test points do not. Nothing in the deploy script, the tests, or the constructor does this.
    function test_positiveControl_derivationIsCheckableOnchain() public view {
        uint256[2][4] memory real = Vectors.nums();
        uint256 g = gasleft();
        for (uint256 rung = 1; rung <= 4; ++rung) {
            assertTrue(_fromPhrase(rung, real[rung - 1][0], real[rung - 1][1]), "real point");
        }
        uint256 used = g - gasleft();
        assertLt(used, 100_000); // ~63k here, including four external curve() calls

        (uint256[2][4] memory bad,) = _tamperedPoints();
        assertFalse(_fromPhrase(1, bad[0][0], bad[0][1]), "tampered rung 1");
        Vectors.Vector[] memory v = Vectors.all();
        assertFalse(_fromPhrase(2, v[9].x, v[9].y), "test point rung 2");
        assertFalse(_fromPhrase(3, v[18].x, v[18].y), "test point rung 3");
        assertFalse(_fromPhrase(4, v[27].x, v[27].y), "test point rung 4");
    }

    function _fromPhrase(uint256 rung, uint256 x, uint256 y) internal view returns (bool) {
        (string memory name, uint256 p, uint256 b,,,) = canary.curve(rung);
        for (uint32 counter; counter < 64; ++counter) {
            uint256 cx = uint256(sha256(abi.encodePacked(LABEL, "|", name, "|", counter))) % p;
            if (cx == x) {
                return y & 1 == 0 && mulmod(y, y, p) == addmod(mulmod(mulmod(x, x, p), x, p), b, p);
            }
            uint256 rhs = addmod(mulmod(mulmod(cx, cx, p), cx, p), b, p);
            if (_expmod(rhs, (p - 1) / 2, p) != p - 1) return false; // an earlier counter had a root
        }
        return false;
    }

    function _expmod(uint256 base, uint256 e, uint256 m) internal view returns (uint256) {
        (bool ok, bytes memory out) = address(5).staticcall(abi.encode(32, 32, 32, base, e, m));
        require(ok);
        return abi.decode(out, (uint256));
    }
}
