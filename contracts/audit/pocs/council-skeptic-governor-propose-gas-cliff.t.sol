// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {console2} from "forge-std/console2.sol";
import {Base} from "test/Base.t.sol";
import {Seal} from "src/seal/Seal.sol";
import {SealFactory} from "src/seal/SealFactory.sol";
import {VerifierRegistry} from "src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "src/interfaces/IPQVerifier.sol";

/// Same as the OOG PoC's SlowFalcon: correct mock signatures, burns `cost` gas per verify.
contract SlowFalcon2 is IPQVerifier {
    bytes32 constant DOMAIN = keccak256("falcon");
    uint256 public immutable cost;
    uint256 public immutable bug;
    constructor(uint256 cost_, uint256 bug_) { cost = cost_; bug = bug_; }
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature) external view returns (bool) {
        uint256 g = gasleft();
        while (g - gasleft() < cost) {}
        bytes memory want = abi.encodePacked(keccak256(abi.encodePacked(DOMAIN, publicKey, message)), bytes8(0x5151515151515151));
        bytes memory got = signature;
        if (got.length != want.length) return false;
        if (bug == 1) got[1] = want[1];
        return keccak256(got) == keccak256(want);
    }
}

contract GovCliff is Base {
    uint256 constant TX_CAP = 16_777_216 - 21_000;
    bytes councilPk = bytes("council falcon");
    bytes councilBackup = bytes("council backup");
    VerifierRegistry r;
    SealFactory f;
    Seal council;

    function _deploy(uint256 cost) internal {
        uint8[] memory algs = new uint8[](2); algs[0] = FALCON; algs[1] = SLH;
        address[] memory vs = new address[](2); vs[0] = address(new SlowFalcon2(cost, 0)); vs[1] = address(slh);
        VerifierRegistry.KnownAnswer[] memory kats = new VerifierRegistry.KnownAnswer[](2);
        kats[0].publicKey = bytes("known-answer public key");
        kats[0].message = bytes("known-answer message");
        kats[0].signature = falcon.sign(kats[0].publicKey, kats[0].message);
        kats[1] = _kat(slh);
        r = new VerifierRegistry(algs, vs, kats);
        f = new SealFactory(r);
        bytes32 d = f.createDigest(keccak256(councilPk), SLH, keccak256(councilBackup));
        council = Seal(payable(f.createSeal(councilPk, SLH, keccak256(councilBackup), falcon.sign(councilPk, abi.encodePacked(d)))));
        r.setGovernor(address(council));
    }

    function _proposeData(address v) internal view returns (bytes memory) {
        VerifierRegistry.KnownAnswer memory empty;
        Seal.Call[] memory calls = _call(address(r), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, v, empty)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(council, councilPk, calls, deadline, 0);
        return abi.encodeCall(Seal.execute, (calls, deadline, 0, councilPk, sig));
    }

    function _try(address target, bytes memory data) internal returns (bool ok) {
        uint256 snap = vm.snapshotState();
        (ok,) = target.call{gas: TX_CAP}(data);
        vm.revertToState(snap);
    }

    function test_sweep() public {
        uint256[8] memory costs = [uint256(3_800_000), 4_000_000, 4_300_000, 4_800_000, 5_200_000, 5_400_000, 6_000_000, 8_000_000];
        for (uint256 i; i < costs.length; ++i) {
            uint256 c = costs[i];
            _deploy(c);
            bool honest = _try(address(council), _proposeData(address(new SlowFalcon2(c, 0))));
            bool buggyIn = _try(address(council), _proposeData(address(new SlowFalcon2(c, 1))));
            // activate an honest proposal (propose at a generous limit so we can measure activate alone)
            VerifierRegistry.KnownAnswer memory empty;
            address nv = address(new SlowFalcon2(c, 0));
            vm.prank(address(council));
            (bool pOk,) = address(r).call{gas: 60_000_000}(abi.encodeCall(VerifierRegistry.propose, (FALCON, nv, empty)));
            vm.warp(vm.getBlockTimestamp() + 30 days);
            bool act = pOk && _try(address(r), abi.encodeCall(VerifierRegistry.activate, (FALCON)));
            console2.log("falcon verify gas", c);
            console2.log("  honest governor propose fits cap", honest);
            console2.log("  KAT-failing verifier slips in at cap (last check skipped)", buggyIn);
            console2.log("  activate fits cap", act);
        }
    }
}

contract GovCliff2 is GovCliff {
    function test_threshold_and_cheapReplacement() public {
        uint256 lo = 4_800_000; uint256 hi = 5_200_000;
        while (hi - lo > 10_000) {
            uint256 mid = (lo + hi) / 2;
            _deploy(mid);
            if (_try(address(council), _proposeData(address(new SlowFalcon2(mid, 0))))) lo = mid; else hi = mid;
        }
        console2.log("max Falcon verify gas at which the governor can propose a same-cost fix", lo);

        _deploy(6_000_000);
        assertFalse(_try(address(council), _proposeData(address(new SlowFalcon2(6_000_000, 0)))), "same-cost fix: impossible");
        assertTrue(_try(address(council), _proposeData(address(new SlowFalcon2(50_000, 0)))), "cheap precompile-style adapter: fine");
    }
}
