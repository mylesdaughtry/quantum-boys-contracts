// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";

/// Final-art rarity: a "legendary" that a fair mint gives 1 Boy in 512 (about one in the whole
/// collection). Any contract minter, in ONE transaction under the EIP-7825 2^24 gas cap, tries
/// counterfactual Seal addresses (free salt: the backup-key hash) until the seed QuantumBoys.mint
/// will write is legendary, then mints it. No block-producer power needed.
contract LegendarySniper {
    QuantumBoys internal immutable boys;
    SealFactory internal immutable factory;
    bytes32 internal immutable keyHash;

    constructor(QuantumBoys b, SealFactory f, bytes32 kh) {
        (boys, factory, keyHash) = (b, f, kh);
    }

    function legendary(bytes32 seed) public pure returns (bool) {
        return uint16(bytes2(seed)) % 512 == 0; // e.g. "Gold Astronaut", 1/512
    }

    function snipe(uint256 from, uint256 tries) external payable returns (uint256 id, uint256 salt, uint256 tried) {
        id = boys.totalMinted() + 1;
        for (uint256 i = from; i < from + tries; ++i) {
            address to = factory.sealAddress(keyHash, 2, keccak256(abi.encode("backup", i)));
            if (legendary(keccak256(abi.encode(block.prevrandao, id, to)))) {
                boys.mint{value: msg.value}(to, 1);
                return (id, i, i - from + 1);
            }
            if (gasleft() < 400_000) break;
        }
        revert("no hit");
    }
}

contract RarityGrindTest is Base {
    function test_legendary1in512_snipedInOneTxUnderGasCap() public {
        vm.warp(mintStart);
        LegendarySniper s = new LegendarySniper(boys, factory, keccak256("attacker falcon pk"));
        // gas per candidate
        uint256 g = gasleft();
        for (uint256 i; i < 100; ++i) {
            s.legendary(keccak256(abi.encode(block.prevrandao, 1, factory.sealAddress(keccak256("x"), 2, bytes32(i)))));
        }
        uint256 per = (g - gasleft()) / 100;
        uint256 perTx = ((1 << 24) - 300_000) / per;
        emit log_named_uint("gas per candidate (approx)", per);
        emit log_named_uint("candidates per 2^24-gas tx", perTx);
        // P(no legendary in perTx tries) = (511/512)^perTx
        uint256 missPpm = 1_000_000;
        for (uint256 i; i < perTx; ++i) missPpm = missPpm * 511 / 512;
        emit log_named_uint("chance a single tx misses, parts per million", missPpm);

        uint256 hits;
        uint256 rounds = 20;
        for (uint256 r; r < rounds; ++r) {
            vm.roll(vm.getBlockNumber() + 1);
            vm.prevrandao(keccak256(abi.encode("beacon", r)));
            vm.prank(alice);
            try s.snipe{value: 0.015 ether, gas: (1 << 24) - 100_000}(r * 100_000, 100_000) returns (uint256 id, uint256, uint256) {
                if (s.legendary(boys.seedOf(id))) ++hits;
            } catch {}
        }
        emit log_named_uint("legendaries sniped in 20 one-tx attempts", hits);
        assertGe(hits, 18, "a 1-in-512 legendary is near-certain per attempt");
    }
}
