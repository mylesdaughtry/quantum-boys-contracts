// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";
import {ArtData} from "../script/ArtData.sol";

/// Draws the current art build (art/build/art.bin) through the real renderer and writes it to
/// previews/, so it can be looked at in a browser: previews/index.html shows every state, and
/// previews/boy-<id>-hover.html is a dormant Boy's hover page.
contract PreviewsTest is Test {
    using Strings for uint256;

    QuantumBoysRenderer renderer;
    bytes32 constant SEED = keccak256("preview reveal");

    function setUp() public {
        bytes memory art = vm.readFileBinary("../art/build/art.bin");
        renderer = new QuantumBoysRenderer(ArtData.store(art, ArtData.CHUNK), art.length, ArtData.CHUNK, keccak256(art));
    }

    function test_writePreviews() public {
        string memory cells;
        cells = string.concat(cells, _cell(7, 0, false, "unrevealed-dormant", "Before the reveal, dormant"));
        cells = string.concat(cells, _cell(7, 0, true, "unrevealed-sealed", "Before the reveal, sealed"));
        cells = string.concat(cells, _cell(7, SEED, false, "dormant", "Boy #7, dormant (grey)"));
        cells = string.concat(cells, _cell(7, SEED, true, "sealed", "Boy #7, sealed"));
        vm.writeFile("previews/boy-7-hover.html", renderer.page(7, SEED));
        cells = string.concat(
            cells,
            "<figure><iframe src='boy-7-hover.html'></iframe><figcaption>Boy #7, dormant: hover or tap (its animation_url)</figcaption></figure>"
        );
        for (uint256 i = 1; i <= 11; ++i) {
            uint256 id = i * 37;
            bool sealed_ = i % 3 != 0;
            cells = string.concat(
                cells,
                _cell(
                    id,
                    SEED,
                    sealed_,
                    sealed_ ? "sealed" : "dormant",
                    string.concat("Boy #", id.toString(), sealed_ ? ", sealed" : ", dormant")
                )
            );
        }
        string memory html = string.concat(
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Quantum Boys - art previews</title>",
            "<style>body{background:#f2f2f2;color:#222;font-family:system-ui,sans-serif;margin:24px}",
            ".grid{display:grid;grid-template-columns:repeat(4,256px);gap:16px}",
            "figure{margin:0}img,iframe{width:256px;height:256px;border:0;display:block}</style></head><body>",
            "<h2>Quantum Boys - art previews (",
            renderer.standIn() ? "STAND-IN art" : "the art in art/build",
            ", drawn by the on-chain renderer)</h2><div class='grid'>",
            cells,
            "</div></body></html>"
        );
        vm.writeFile("previews/index.html", html);
    }

    function _cell(uint256 id, bytes32 seed, bool isSealed, string memory state, string memory caption)
        internal
        returns (string memory)
    {
        string memory file = string.concat("boy-", id.toString(), "-", state, ".svg");
        vm.writeFile(string.concat("previews/", file), renderer.svg(id, seed, isSealed));
        return string.concat("<figure><img src='", file, "'><figcaption>", caption, "</figcaption></figure>");
    }
}
