// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";

/// Writes the placeholder art to previews/ so it can be looked at in a browser.
/// previews/index.html shows every state side by side.
contract PreviewsTest is Test {
    using Strings for uint256;

    QuantumBoysRenderer renderer;

    function setUp() public {
        renderer = new QuantumBoysRenderer();
    }

    function test_writePreviews() public {
        bytes32 key = keccak256("example seal key");
        string memory cells;
        // The same Boy through its life: dormant, sealed, then as the canary rungs fall.
        cells = string.concat(cells, _cell(7, "Dormant (not sealed)", false, 0, 0));
        cells = string.concat(cells, _cell(7, "Sealed", true, key, 0));
        cells = string.concat(cells, _cell(7, "Sealed, rung 1 fell", true, key, 0x1));
        cells = string.concat(cells, _cell(7, "Sealed, all 4 rungs fell", true, key, 0xF));
        // A spread of other Boys, sealed, to show the traits.
        for (uint256 id = 1; id <= 8; ++id) {
            cells = string.concat(
                cells, _cell(id * 37, string.concat("Boy #", (id * 37).toString(), " sealed"), true, keccak256(abi.encode(id)), 0)
            );
        }
        string memory html = string.concat(
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Quantum Boys - placeholder art</title>",
            "<style>body{background:#050608;color:#c9ced6;font-family:monospace;margin:24px}",
            ".grid{display:grid;grid-template-columns:repeat(4,256px);gap:16px}",
            "figure{margin:0}figure svg{width:256px;height:256px;border-radius:8px}</style></head><body>",
            "<h2>Quantum Boys - placeholder art (on-chain SVG)</h2><div class='grid'>",
            cells,
            "</div></body></html>"
        );
        vm.writeFile("previews/index.html", html);
    }

    function _cell(uint256 id, string memory caption, bool isSealed, bytes32 key, uint256 mask)
        internal
        returns (string memory)
    {
        bytes32 seed = keccak256(abi.encode("preview", id));
        string memory image = renderer.svg(id, seed, isSealed, key, mask);
        vm.writeFile(string.concat("previews/boy-", id.toString(), "-", isSealed ? "sealed" : "dormant", "-", mask.toString(), ".svg"), image);
        return string.concat("<figure>", image, "<figcaption>", caption, "</figcaption></figure>");
    }
}
