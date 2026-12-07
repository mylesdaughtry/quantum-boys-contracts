// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "./Base.t.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";
import {ArtData} from "../script/ArtData.sol";

/// The layered art renderer, on the stand-in art (test/data/art-standin). The builder's list of the
/// 512 combinations (art.json) is the reference; the drawings are read back from art.bin here with
/// a decoder of our own, so the contract is checked against both.
contract RendererTest is Base {
    using stdJson for string;

    bytes art;
    string manifest;
    bytes32 constant SEED = keccak256("a reveal");
    uint256 constant TX_GAS_CAP = 16_777_216;

    function setUp() public override {
        super.setUp();
        art = vm.readFileBinary(STAND_IN_ART);
        manifest = vm.readFile("test/data/art-standin/art.json");
    }

    // ---------------------------------------------------------------- reading art.bin here

    function _u32(bytes memory b, uint256 pos) internal pure returns (uint256 v) {
        for (uint256 i; i < 4; ++i) {
            v = (v << 8) | uint8(b[pos + i]);
        }
    }

    function _slice(bytes memory b, uint256 pos, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i; i < n; ++i) {
            out[i] = b[pos + i];
        }
    }

    function _layers() internal view returns (uint256) {
        return _u32(art, 8);
    }

    /// The drawing of piece `p` of layer `l`.
    function _piece(uint256 l, uint256 p) internal view returns (bytes memory) {
        uint256 table = _u32(art, _u32(art, 32) + l * 16 + 12);
        uint256 e = table + p * 16;
        return _slice(art, _u32(art, e + 8), _u32(art, e + 12));
    }

    function _comboPieces(uint256 index) internal view returns (bytes memory drawing) {
        uint256 n = _layers();
        uint256 pos = _u32(art, 36) + index * n;
        for (uint256 l; l < n; ++l) {
            drawing = bytes.concat(drawing, _piece(l, uint8(art[pos + l])));
        }
    }

    function _has(string memory hay, string memory needle) internal pure returns (bool) {
        return vm.indexOf(hay, needle) != type(uint256).max;
    }

    function _count(string memory hay, string memory needle) internal pure returns (uint256 n) {
        bytes memory h = bytes(hay);
        bytes memory k = bytes(needle);
        for (uint256 i; i + k.length <= h.length; ++i) {
            bool same = true;
            for (uint256 j; j < k.length && same; ++j) {
                same = h[i + j] == k[j];
            }
            if (same) ++n;
        }
    }

    function _idWith(uint256 index, bytes32 seed) internal pure returns (uint256) {
        uint256 offset = uint256(keccak256(abi.encode(seed, "QuantumBoys/v2:art-offset"))) % 512;
        return (index + 512 - offset) % 512 + 1;
    }

    // ---------------------------------------------------------------- what it holds

    function test_holdsTheFile() public view {
        assertEq(renderer.artHash(), keccak256(art));
        assertEq(renderer.artLength(), art.length);
        assertEq(renderer.chunkSize(), ArtData.CHUNK);
        assertEq(renderer.chunkCount(), ArtData.count(art.length, ArtData.CHUNK));
        assertEq(renderer.chunks(0).code, bytes.concat(hex"00", _slice(art, 0, art.length)));
        assertTrue(renderer.standIn());
    }

    function test_pieces_matchTheBuildersList() public view {
        string memory m = manifest; // one copy out of storage, not one a lookup
        for (uint256 i; i < 512; ++i) {
            (string[] memory layers, string[] memory names) = renderer.pieces(i);
            assertEq(layers.length, _layers());
            for (uint256 l; l < layers.length; ++l) {
                string memory pos = string.concat("[", vm.toString(l), "]");
                assertEq(layers[l], m.readString(string.concat(".layers", pos, ".name")));
                assertEq(names[l], m.readString(string.concat(".combinations[", vm.toString(i), "]", pos)));
            }
        }
    }

    function testFuzz_comboOf_givesEveryBoyADifferentCombination(bytes32 seed) public view {
        vm.assume(seed != 0);
        uint256[2] memory taken;
        for (uint256 id = 1; id <= 512; ++id) {
            uint256 c = renderer.comboOf(id, seed);
            assertEq(id, _idWith(c, seed));
            uint256 bit = 1 << (c % 256);
            assertEq(taken[c / 256] & bit, 0, "two Boys share a combination");
            taken[c / 256] |= bit;
        }
    }

    function test_refuses_boysThatDontExist() public {
        vm.expectRevert(QuantumBoysRenderer.NoSuchBoy.selector);
        renderer.tokenURI(0, SEED, false);
        vm.expectRevert(QuantumBoysRenderer.NoSuchBoy.selector);
        renderer.tokenURI(513, SEED, false);
        vm.expectRevert(QuantumBoysRenderer.NoSuchBoy.selector);
        renderer.pieces(512);
        vm.expectRevert(QuantumBoysRenderer.NoSuchBoy.selector);
        renderer.page(1, 0);
    }

    // ---------------------------------------------------------------- the four looks

    function test_beforeTheReveal_everyBoyLooksTheSame() public view {
        string memory a = renderer.svg(1, 0, false);
        assertEq(a, renderer.svg(300, 0, false));
        assertTrue(_has(a, 'filter="url(#qb-mist)"'), "no unrevealed picture: the most common Boy, blurred");
        assertTrue(_has(a, 'filter="url(#qb-grey)"'));
        // The most common Boy: the most common piece of each layer.
        bytes memory most;
        for (uint256 l; l < _layers(); ++l) {
            most = bytes.concat(most, _piece(l, uint8(art[_u32(art, 24) + l])));
        }
        assertTrue(_has(a, string(most)));

        string memory json = renderer.metadata(1, 0, true);
        assertEq(json.readString(".attributes[0].value"), "Sealed");
        assertEq(json.readString(".attributes[1].trait_type"), "Revealed");
        assertEq(json.readString(".attributes[1].value"), "No");
        assertFalse(vm.keyExistsJson(json, ".animation_url"));
        assertFalse(_has(renderer.svg(1, 0, true), "qb-grey"));
    }

    function test_dormant_isGreyAndHasAHoverPage() public view {
        uint256 id = 7;
        uint256 index = renderer.comboOf(id, SEED);
        string memory image = renderer.svg(id, SEED, false);
        assertTrue(_has(image, 'filter="url(#qb-grey)"'));
        assertTrue(_has(image, string(_comboPieces(index))), "the pieces, back to front");

        string memory json = renderer.metadata(id, SEED, false);
        assertEq(json.readString(".name"), "Quantum Boy #7");
        assertEq(json.readString(".image"), string.concat("data:image/svg+xml;base64,", Base64.encode(bytes(image))));
        string memory hover = renderer.page(id, SEED);
        assertEq(json.readString(".animation_url"), string.concat("data:text/html;base64,", Base64.encode(bytes(hover))));
        assertEq(json.readString(".attributes[0].trait_type"), "State");
        assertEq(json.readString(".attributes[0].value"), "Dormant");
        for (uint256 l; l < _layers(); ++l) {
            string memory pos = string.concat(".attributes[", vm.toString(l + 1), "]");
            assertEq(json.readString(string.concat(pos, ".trait_type")), manifest.readString(string.concat(".layers[", vm.toString(l), "].name")));
            assertEq(
                json.readString(string.concat(pos, ".value")),
                manifest.readString(string.concat(".combinations[", vm.toString(index), "][", vm.toString(l), "]"))
            );
        }

        // The page: the same drawing, grey by CSS until hovered or tapped; no script, no grey filter.
        assertTrue(_has(hover, "filter:grayscale(1)"));
        assertTrue(_has(hover, "label:hover svg,#c:checked+label svg{filter:none}"));
        assertTrue(_has(hover, string(_comboPieces(index))));
        assertFalse(_has(hover, "qb-grey"));
        assertFalse(_has(hover, "<script"));
        // and the browser is told so, before anything else in the page can count
        assertTrue(
            _has(
                hover,
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'\">"
            )
        );
    }

    function test_sealed_isTheArtInColour_withNothingAdded() public view {
        uint256 index = renderer.comboOf(7, SEED);
        assertEq(
            renderer.svg(7, SEED, true),
            string.concat(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 1000" width="1000" height="1000"><svg viewBox="',
                manifest.readString(".viewBox"),
                '" width="1000" height="1000">',
                string(_comboPieces(index)),
                "</svg></svg>"
            )
        );
        string memory json = renderer.metadata(7, SEED, true);
        assertEq(json.readString(".attributes[0].value"), "Sealed");
        assertFalse(vm.keyExistsJson(json, ".animation_url"), "sealed Boys are in colour already");
    }

    /// The reveal Monte Carlo (audit/montecarlo/mc_reveal.py) redoes the seed and the shift in Python.
    /// These are the vectors it prints: the contract code must give the same shifts.
    function test_montecarlo_offsetVectors() public view {
        address boysAt = 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853;
        uint16[5] memory want = [uint16(227), 144, 244, 256, 383];
        for (uint256 i = 1; i <= 5; ++i) {
            bytes32 blockHash = keccak256(bytes(string.concat("mc reveal vector ", vm.toString(i))));
            bytes32 seed = keccak256(abi.encode(blockHash, boysAt)); // as QuantumBoys.reveal makes it
            assertEq(renderer.comboOf(1, seed), want[i - 1]); // Boy 1 gets combination 0 + shift
        }
    }

    function test_tokenURI_isTheMetadataInBase64() public view {
        assertEq(
            renderer.tokenURI(9, SEED, true),
            string.concat("data:application/json;base64,", Base64.encode(bytes(renderer.metadata(9, SEED, true))))
        );
    }

    function test_anotherRevealMovesTheArt() public view {
        assertTrue(renderer.comboOf(1, SEED) != renderer.comboOf(1, keccak256("another reveal")));
    }

    // ---------------------------------------------------------------- data contracts

    function test_smallDataContracts_drawTheSame() public {
        uint256[3] memory sizes = [uint256(997), 4096, 64];
        for (uint256 s; s < sizes.length; ++s) {
            QuantumBoysRenderer r = _renderer(art, sizes[s]);
            assertEq(r.chunkCount(), ArtData.count(art.length, sizes[s]));
            for (uint256 id = 1; id <= 512; id += 73) {
                assertEq(r.metadata(id, SEED, id % 2 == 0), renderer.metadata(id, SEED, id % 2 == 0));
            }
            assertEq(r.metadata(5, 0, false), renderer.metadata(5, 0, false));
        }
    }

    function test_gas_theBiggestBoyFitsOneTransaction() public {
        uint256 index = manifest.readUint(".largestBoy.combination");
        uint256 id = _idWith(index, SEED);
        assertEq(renderer.comboOf(id, SEED), index);
        uint256 g = gasleft();
        renderer.tokenURI(id, SEED, false); // dormant: the picture and the hover page
        uint256 dormant = g - gasleft();
        g = gasleft();
        renderer.tokenURI(id, SEED, true);
        uint256 sealed_ = g - gasleft();
        assertLt(dormant, TX_GAS_CAP);
        assertLt(sealed_, TX_GAS_CAP);
        emit log_named_uint("tokenURI gas, biggest Boy, dormant", dormant);
        emit log_named_uint("tokenURI gas, biggest Boy, sealed", sealed_);
    }

    // ---------------------------------------------------------------- broken art is refused

    function _put(bytes memory a, uint256 pos, uint256 v) internal pure returns (bytes memory b) {
        b = bytes.concat(a);
        for (uint256 i; i < 4; ++i) {
            b[pos + i] = bytes1(uint8(v >> (8 * (3 - i))));
        }
    }

    function _refused(bytes memory a, string memory why) internal {
        address[] memory cs = ArtData.store(a, ArtData.CHUNK);
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, why));
        new QuantumBoysRenderer(cs, a.length, ArtData.CHUNK, keccak256(a));
    }

    function test_refuses_piecesThatDontAddUp() public {
        address[] memory cs = ArtData.store(art, 4096);
        bytes32 h = keccak256(art);
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, "hash"));
        new QuantumBoysRenderer(cs, art.length, 4096, keccak256("other art"));
        address[] memory fewer = new address[](cs.length - 1);
        for (uint256 i; i < fewer.length; ++i) {
            fewer[i] = cs[i];
        }
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, "chunk count"));
        new QuantumBoysRenderer(fewer, art.length, 4096, h);
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, "chunk length"));
        new QuantumBoysRenderer(cs, art.length, 4095, h); // pieces cut at another size
        (cs[0], cs[1]) = (cs[1], cs[0]);
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, "hash"));
        new QuantumBoysRenderer(cs, art.length, 4096, h); // out of order
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, "chunk size"));
        new QuantumBoysRenderer(cs, art.length, 24_576, h);
    }

    /// Audit run 2, R-1: "State" and "Revealed" are traits the renderer adds itself, so no layer may
    /// take either name, in any case, and no two layers may share one.
    function test_refuses_reservedOrRepeatedLayerNames() public {
        uint256 lt = _u32(art, 32);
        uint256 namePos = _u32(art, lt); // layer 0's name, "Background"
        bytes memory a = _put(art, lt + 4, 5);
        bytes memory state = "sTaTe";
        for (uint256 i; i < 5; ++i) {
            a[namePos + i] = state[i];
        }
        _refused(a, "reserved layer name");
        bytes memory b = _put(_put(art, lt + 16, namePos), lt + 20, _u32(art, lt + 4)); // layer 1 named as layer 0
        _refused(b, "two layers with one name");
    }

    function test_refuses_aDataContractThatCanBeCalled() public {
        address[] memory cs = ArtData.store(art, ArtData.CHUNK);
        vm.etch(cs[0], bytes.concat(hex"5b", art)); // JUMPDEST instead of STOP
        vm.expectRevert(abi.encodeWithSelector(QuantumBoysRenderer.BadArt.selector, "chunk does not start with STOP"));
        new QuantumBoysRenderer(cs, art.length, ArtData.CHUNK, keccak256(art));
    }

    function test_refuses_aBrokenLayout() public {
        uint256 lt = _u32(art, 32);
        uint256 firstTable = _u32(art, lt + 12);
        uint256 combos = _u32(art, 36);
        bytes memory a = bytes.concat(art);
        a[0] = "X";
        _refused(a, "not an art file");
        _refused(_put(art, 4, 4), "flags");
        _refused(_put(art, 8, 0), "layers");
        _refused(_put(art, 8, 33), "layers");
        _refused(_put(art, 12, 511), "not 512 combinations");
        _refused(_put(art, 32, art.length - 8), "out of bounds");
        _refused(_put(art, 20, 0), "viewBox");
        _refused(_put(art, lt + 8, 0), "pieces");
        _refused(_put(art, lt + 12, art.length), "out of bounds");
        _refused(_put(art, firstTable + 12, art.length), "out of bounds"); // a drawing past the end
        _refused(_put(art, firstTable + 4, 0), "name length");
        a = bytes.concat(art);
        a[combos] = bytes1(uint8(_u32(art, lt + 8))); // a piece number one past the layer's last
        _refused(a, "combination");
        a = bytes.concat(art);
        a[_u32(art, 24)] = 0xff;
        _refused(a, "unrevealed combination");
        _refused(_put(_put(art, 4, 1), 28, 0), "unrevealed picture"); // not blurred: there must be a picture
    }

    function test_refuses_namesThatWouldBreakTheJson() public {
        uint256 nameAt = _u32(art, _u32(art, 32)); // the first layer's name
        bytes memory a = bytes.concat(art);
        a[nameAt] = '"';
        _refused(a, "name");
        a = bytes.concat(art);
        a[nameAt] = "\\";
        _refused(a, "name");
        a = bytes.concat(art);
        a[nameAt] = 0x0a;
        _refused(a, "name");
        a = bytes.concat(art);
        a[_u32(art, 16)] = "x"; // the viewBox takes numbers only
        _refused(a, "viewBox");
    }
}
