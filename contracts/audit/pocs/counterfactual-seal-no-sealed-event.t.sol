// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Vm} from "forge-std/Vm.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";

/// Claim: a Boy minted (or sent) to a Seal's predicted address before createSeal becomes sealed
/// when the Seal is created, but the Boys contract never emits Sealed or MetadataUpdate for it.
/// When it later leaves the Seal, Unsealed fires with no matching Sealed.
contract CounterfactualSealNoSealedEventPoC is Base {
    bytes32 constant SEALED = keccak256("Sealed(uint256,address)");
    bytes32 constant UNSEALED = keccak256("Unsealed(uint256,address)");
    bytes32 constant METADATA_UPDATE = keccak256("MetadataUpdate(uint256)");
    bytes32 constant BATCH_METADATA_UPDATE = keccak256("BatchMetadataUpdate(uint256,uint256)");

    /// Number of logs from the Boys contract with this topic0 that are about `id`
    /// (Sealed/Unsealed/MetadataUpdate for `id`, or a BatchMetadataUpdate range covering it).
    function _count(Vm.Log[] memory logs, bytes32 topic0, uint256 id) internal view returns (uint256 n) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(boys) || logs[i].topics.length == 0) continue;
            if (logs[i].topics[0] != topic0) continue;
            if (topic0 == SEALED || topic0 == UNSEALED) {
                if (uint256(logs[i].topics[1]) == id) ++n;
            } else if (topic0 == METADATA_UPDATE) {
                if (abi.decode(logs[i].data, (uint256)) == id) ++n;
            } else if (topic0 == BATCH_METADATA_UPDATE) {
                (uint256 from, uint256 to) = abi.decode(logs[i].data, (uint256, uint256));
                if (from <= id && id <= to) ++n;
            }
        }
    }

    function _concat(Vm.Log[] memory a, Vm.Log[] memory b) internal pure returns (Vm.Log[] memory c) {
        c = new Vm.Log[](a.length + b.length);
        for (uint256 i; i < a.length; ++i) c[i] = a[i];
        for (uint256 i; i < b.length; ++i) c[a.length + i] = b[i];
    }

    /// Mint straight into the predicted address, then create the Seal.
    function test_mintToPredictedSeal_silentlySealed_thenOrphanUnsealed() public {
        address predicted = factory.sealAddress(keccak256(alicePk), SLH, keccak256(aliceBackupPk));
        assertEq(predicted.code.length, 0, "Seal not created yet");

        // 1) mint 10 Boys to the predicted address (README: "The Seal's address is known in advance")
        vm.recordLogs();
        _mint(predicted, 10);
        Vm.Log[] memory history = vm.getRecordedLogs();
        assertEq(boys.ownerOf(1), predicted);
        assertFalse(boys.isSealed(1), "dormant before the Seal exists");
        string memory uriBefore = boys.tokenURI(1);
        assertEq(_count(history, SEALED, 1), 0, "mint emitted no Sealed");
        assertEq(_count(history, METADATA_UPDATE, 1), 0, "mint emitted no MetadataUpdate");

        // 2) create the Seal at that address
        vm.recordLogs();
        Seal seal = _aliceSeal();
        Vm.Log[] memory createLogs = vm.getRecordedLogs();
        assertEq(address(seal), predicted);
        uint256 boysLogsOnCreate;
        for (uint256 i; i < createLogs.length; ++i) {
            if (createLogs[i].emitter == address(boys)) ++boysLogsOnCreate;
        }
        assertEq(boysLogsOnCreate, 0, "createSeal makes the Boys contract emit nothing");
        history = _concat(history, createLogs);

        // 3) on-chain state flipped silently: all 10 are now sealed, art/trait changed
        for (uint256 id = 1; id <= 10; ++id) {
            assertTrue(boys.isSealed(id), "sealed by state");
            assertEq(_count(history, SEALED, id), 0, "but never a Sealed event");
            assertEq(_count(history, METADATA_UPDATE, id), 0, "and never a MetadataUpdate");
            assertEq(_count(history, BATCH_METADATA_UPDATE, id), 0, "nor a BatchMetadataUpdate");
        }
        assertTrue(keccak256(bytes(boys.tokenURI(1))) != keccak256(bytes(uriBefore)), "metadata changed silently");

        // 4) Boy 1 leaves the Seal: Unsealed fires with no matching Sealed ever
        vm.recordLogs();
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(seal), bob, 1))), 0);
        history = _concat(history, vm.getRecordedLogs());
        assertEq(boys.ownerOf(1), bob);
        assertEq(_count(history, UNSEALED, 1), 1, "Unsealed emitted");
        assertEq(_count(history, SEALED, 1), 0, "orphan: no Sealed ever emitted for Boy 1");
    }

    /// Transfer into the predicted address, then create the Seal.
    function test_transferToPredictedSeal_silentlySealed() public {
        _mint(alice, 1);
        address predicted = factory.sealAddress(keccak256(alicePk), SLH, keccak256(aliceBackupPk));

        vm.recordLogs();
        vm.prank(alice);
        boys.transferFrom(alice, predicted, 1);
        Seal seal = _aliceSeal();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(address(seal), predicted);
        assertTrue(boys.isSealed(1));
        assertEq(_count(logs, SEALED, 1), 0, "no Sealed event");
        assertEq(_count(logs, METADATA_UPDATE, 1), 0, "no MetadataUpdate event");
    }
}
