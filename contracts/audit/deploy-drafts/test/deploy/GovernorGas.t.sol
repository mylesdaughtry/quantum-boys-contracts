// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {DryRunVerifier} from "../../script/DeployQuantumBoys.s.sol";

/// Measures what the governor Seal needs, in ONE transaction, to replace the Falcon verifier:
/// Seal.execute (1 Falcon verify) -> registry.propose (3 known-answer verifies of the new one).
contract GovernorGasTest is Test {
    function _measure(uint256 falconGas, uint256 newGas) internal returns (uint256 used) {
        DryRunVerifier f = new DryRunVerifier("falcon", falconGas);
        DryRunVerifier s = new DryRunVerifier("slh-dsa", 0);
        VerifierRegistry.KnownAnswer[] memory k = new VerifierRegistry.KnownAnswer[](2);
        k[0].publicKey = "kat pk"; k[0].message = "kat msg"; k[0].signature = f.sign(k[0].publicKey, k[0].message);
        k[1].publicKey = "kat pk"; k[1].message = "kat msg"; k[1].signature = s.sign(k[1].publicKey, k[1].message);
        uint8[] memory a = new uint8[](2); (a[0], a[1]) = (1, 2);
        address[] memory v = new address[](2); (v[0], v[1]) = (address(f), address(s));
        VerifierRegistry r = new VerifierRegistry(a, v, k);
        SealFactory fac = new SealFactory(r);
        bytes memory pk = new bytes(897); pk[0] = 0x09; pk[1] = 0x42; // Falcon-512 public key size
        bytes32 bh = keccak256("backup");
        bytes memory ps = f.sign(pk, abi.encodePacked(fac.createDigest(keccak256(pk), 2, bh)));
        Seal gov = Seal(payable(fac.createSeal(pk, 2, bh, ps)));
        r.setGovernor(address(gov));

        DryRunVerifier next = new DryRunVerifier("falcon", newGas);
        VerifierRegistry.KnownAnswer memory none;
        Seal.Call[] memory calls = new Seal.Call[](1);
        calls[0] = Seal.Call(address(r), 0, abi.encodeCall(VerifierRegistry.propose, (1, address(next), none)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = f.sign(pk, abi.encodePacked(gov.executeDigest(calls, deadline, 0, 0)));
        // pad the test signature to Falcon-512's 666 bytes so calldata cost is realistic
        bytes memory data = abi.encodeCall(Seal.execute, (calls, deadline, 0, pk, sig));
        uint256 g = gasleft();
        (bool ok,) = address(gov).call(data);
        used = g - gasleft();
        require(ok, "execute failed");
        (address pend,) = r.pending(1);
        require(pend == address(next), "not proposed");
        uint256 nz;
        for (uint256 i; i < data.length; ++i) if (data[i] != 0) ++nz;
        used += 21_000 + nz * 16 + (data.length - nz) * 4 + (666 - sig.length) * 16;
    }

    function test_governorReplacesFalcon_gasVsCap() public {
        uint256[3] memory costs = [uint256(1_400_000), 3_800_000, 4_200_000];
        for (uint256 i; i < 3; ++i) {
            uint256 used = _measure(costs[i], costs[i]);
            emit log_named_uint(string.concat("Falcon verify ", vm.toString(costs[i]), ": governor execute->propose tx gas"), used);
            emit log_named_string("  fits 2^24", used <= (1 << 24) ? "yes" : "NO");
            emit log_named_string("  fits with a 1.3x gas estimate", used * 13 / 10 <= (1 << 24) ? "yes" : "NO");
        }
    }
}
