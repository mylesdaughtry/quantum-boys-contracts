// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";
import {ArtData} from "../script/ArtData.sol";

/// The art in art/build (your art once you build it with art/build_art.py; the stand-in until then),
/// through the real renderer: every Boy has the pieces art.json lists, and the Boy with the most to
/// draw renders within one transaction's gas in every state. Run after every art build.
contract ArtBuildTest is Test {
    using stdJson for string;

    uint256 constant TX_GAS_CAP = 16_777_216; // EIP-7825
    bytes art;
    string manifest;
    QuantumBoysRenderer renderer;

    function setUp() public {
        art = vm.readFileBinary("../art/build/art.bin");
        manifest = vm.readFile("../art/build/art.json");
        renderer = new QuantumBoysRenderer(ArtData.store(art, ArtData.CHUNK), art.length, ArtData.CHUNK, keccak256(art));
    }

    function test_art_jsonDescribesThisFile() public view {
        assertEq(manifest.readUint(".bytes"), art.length, "art.json is from another build: run art/build_art.py again");
        assertEq(
            string.concat("0x", manifest.readString(".sha256")),
            vm.toString(sha256(art)),
            "art.json is from another build: run art/build_art.py again"
        );
        assertEq(manifest.readBool(".standIn"), renderer.standIn());
        assertEq(manifest.readUint(".dataContracts"), renderer.chunkCount());
    }

    function test_art_everyBoyHasTheListedPieces() public view {
        string memory m = manifest;
        for (uint256 i; i < 512; ++i) {
            (string[] memory layers, string[] memory names) = renderer.pieces(i);
            for (uint256 l; l < layers.length; ++l) {
                string memory pos = string.concat("[", vm.toString(l), "]");
                assertEq(layers[l], m.readString(string.concat(".layers", pos, ".name")));
                assertEq(names[l], m.readString(string.concat(".combinations[", vm.toString(i), "]", pos)));
            }
        }
    }

    function test_art_theBiggestBoyFitsOneTransaction() public {
        uint256 index = manifest.readUint(".largestBoy.combination");
        bytes32 seed = keccak256("art build check");
        uint256 id = 1;
        while (renderer.comboOf(id, seed) != index) {
            ++id;
        }
        string[4] memory looks = ["before the reveal", "dormant", "sealed", "hover page"];
        for (uint256 k; k < 4; ++k) {
            uint256 g = gasleft();
            if (k == 0) renderer.tokenURI(id, 0, false);
            else if (k == 3) renderer.page(id, seed);
            else renderer.tokenURI(id, seed, k == 2);
            uint256 used = g - gasleft();
            emit log_named_uint(string.concat("gas to draw the biggest Boy, ", looks[k]), used);
            assertLt(used, TX_GAS_CAP, "too much to draw: make the layer files smaller");
        }
    }
}
