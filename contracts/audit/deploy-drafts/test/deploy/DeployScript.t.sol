// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {DeployQuantumBoys} from "../../script/DeployQuantumBoys.s.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";

/// The deploy script's on-chain assertions, exercised: a clean dry run passes; each tampered
/// deployment is refused by verifyDeployment(); KAT gas over the cap is refused before broadcast.
contract DeployScriptTest is Test {
    DeployQuantumBoys.Deployed d;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.setEnv("DRY_RUN", "true");
        DeployQuantumBoys s = new DeployQuantumBoys();
        s.setDryRunGas(0, 0);
        s.run();
        d = s.deployed();
    }

    function _verify(address governor, bytes memory why) internal {
        DeployQuantumBoys v = new DeployQuantumBoys();
        if (why.length != 0) vm.expectRevert(why);
        v.verifyDeployment(d.boys, governor);
    }

    function _canarySlotOf(uint256 rung, uint256 value) internal returns (bytes32) {
        vm.record();
        d.canary.rungInfo(rung);
        (bytes32[] memory reads,) = vm.accesses(address(d.canary));
        for (uint256 i; i < reads.length; ++i) {
            if (uint256(vm.load(address(d.canary), reads[i])) == value) return reads[i];
        }
        revert("slot not found");
    }

    function test_cleanDeployVerifies() public {
        _verify(address(d.governor), "");
    }

    function test_refuses_governorThatIs7702DelegatedEoa() public {
        address eoa = makeAddr("deployer's smart-account EOA");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(d.governor)));
        vm.store(address(d.registry), bytes32(0), bytes32(uint256(uint160(eoa)))); // registry.governor
        _verify(eoa, "7702 designator where a contract should be");
    }

    function test_refuses_governorThatIsNotASeal() public {
        address other = address(d.canary); // any contract that is not a factory Seal
        vm.store(address(d.registry), bytes32(0), bytes32(uint256(uint160(other))));
        _verify(other, "governor is not a factory Seal");
    }

    function test_refuses_canaryPointNotFromLabel() public {
        uint256 x = d.canary.rungInfo(1).x;
        vm.store(address(d.canary), _canarySlotOf(1, x), bytes32(x ^ 1));
        _verify(address(d.governor), "canary rung x != NUMS(LABEL)");
    }

    function test_refuses_canaryOddRoot() public {
        uint256 p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F; // secp256k1
        uint256 y = d.canary.rungInfo(4).y;
        vm.store(address(d.canary), _canarySlotOf(4, y), bytes32(p - y)); // same x, other root
        _verify(address(d.governor), "rung y is not the even root");
    }

    function test_refuses_treasuryThatRefusesEth() public {
        vm.etch(d.boys.treasury(), hex"5f5ffd"); // PUSH0 PUSH0 REVERT
        _verify(address(d.governor), abi.encodeWithSignature("PayFailed()"));
    }

    function test_refuses_katGasOverCap() public {
        DeployQuantumBoys s = new DeployQuantumBoys();
        s.setDryRunGas(9_000_000, 9_000_000);
        vm.expectRevert(bytes("registry deploy (KATs): over the EIP-7825 2^24 cap"));
        s.run();
    }

    function test_refuses_katGasThatOnlyFitsWithoutForgeMultiplier() public {
        DeployQuantumBoys s = new DeployQuantumBoys();
        s.setDryRunGas(2_000_000, 2_000_000);
        vm.expectRevert(bytes("registry deploy (KATs): fits 2^24 but not with forge's estimate multiplier; pass --gas-estimate-multiplier"));
        s.run();
    }

    /// One Falcon verify at 4.15M gas: the registry constructor runs 3 Falcon KATs, so its deploy
    /// tx needs ~13.97M (fits 2^24) but forge sends gasLimit ~18.16M and the node rejects it, after
    /// the canary is already on chain. The script refuses before broadcasting anything.
    function test_refuses_slowFalconRegistryDeployOverForgeMultiplier() public {
        DeployQuantumBoys s = new DeployQuantumBoys();
        s.setDryRunGas(4_150_000, 0);
        vm.expectRevert(bytes("registry deploy (KATs): fits 2^24 but not with forge's estimate multiplier; pass --gas-estimate-multiplier"));
        s.run();
    }
}
