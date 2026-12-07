// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {IQuantumBoysRenderer} from "./interfaces/IQuantumBoysRenderer.sol";

/// @title  Quantum Boys renderer
/// @notice Draws each Boy from art layers stored on Ethereum. Nothing is hosted anywhere else.
///
///         The art file (art/build/art.bin, made by art/build_art.py from the artist's layer
///         files) holds the layers and 512 different combinations of them, fixed and public before
///         the sale. Which Boy gets which combination is decided by the reveal after the sale: Boy
///         `id` gets combination (id - 1 + offset) mod 512, the offset coming from the reveal seed.
///
///           - Before the reveal every Boy shows the same unrevealed picture (or, if the art has
///             none, its most common combination, blurred).
///           - Dormant Boys (not in a protected Seal) are drawn in grey. Their `animation_url` is a
///             small page that shows the colours while you hover over it, or after you tap it.
///           - Sealed Boys are drawn in colour, exactly as the art draws them, with nothing added.
///
///         The file is kept in data contracts: each one's code is a 0x00 (STOP, so it can't be
///         called) and then the next `chunkSize` bytes of the file. The constructor checks the
///         pieces against `artHash` and the file's layout, so every later read stays in bounds.
///         Nothing can change the art afterwards.
contract QuantumBoysRenderer is IQuantumBoysRenderer {
    using Strings for uint256;

    uint256 public constant BOYS = 512;
    uint256 public constant MAX_CHUNK = 24_575; // the 24,576-byte code limit, less the STOP
    uint256 internal constant HEADER = 40;
    uint256 internal constant ENTRY = 16;
    uint256 internal constant MAX_LAYERS = 32;
    uint256 internal constant MAX_NAME = 64;
    uint256 internal constant FLAG_STAND_IN = 1;
    uint256 internal constant FLAG_MIST = 2;

    string internal constant DESCRIPTION =
        "Quantum Boys. A Boy is Sealed while it sits in a Seal, a wallet that acts only on a post-quantum signature checked on Ethereum, and that check has not been proved broken. Dormant Boys are grey; once revealed, hover or tap to see their colours. State shows where the Boy is right now, not a permanent trait.";

    error BadArt(string why);
    error NoSuchBoy();

    /// keccak256 of the whole art file.
    bytes32 public immutable artHash;
    uint256 public immutable artLength;
    uint256 public immutable chunkSize;
    uint256 internal immutable layerCount;
    uint256 internal immutable flags;
    uint256 internal immutable viewBoxAt;
    uint256 internal immutable viewBoxLength;
    uint256 internal immutable unrevealedAt;
    uint256 internal immutable unrevealedLength;
    uint256 internal immutable layerTable;
    uint256 internal immutable comboTable;

    /// The data contracts holding the art file, in order.
    address[] public chunks;

    constructor(address[] memory chunks_, uint256 length, uint256 chunkSize_, bytes32 artHash_) {
        if (chunkSize_ == 0 || chunkSize_ > MAX_CHUNK) revert BadArt("chunk size");
        if (length < HEADER || chunks_.length != (length + chunkSize_ - 1) / chunkSize_) revert BadArt("chunk count");
        bytes memory art = new bytes(length);
        for (uint256 i; i < chunks_.length; ++i) {
            address c = chunks_[i];
            uint256 n = i + 1 < chunks_.length ? chunkSize_ : length - i * chunkSize_;
            if (c.code.length != n + 1) revert BadArt("chunk length");
            uint256 first;
            assembly ("memory-safe") {
                extcodecopy(c, 0, 0, 1)
                first := byte(0, mload(0))
                extcodecopy(c, add(add(art, 0x20), mul(i, chunkSize_)), 1, n)
            }
            if (first != 0) revert BadArt("chunk does not start with STOP");
        }
        if (keccak256(art) != artHash_) revert BadArt("hash");

        if (bytes4(_at(art, 0, 4)) != "QBA1") revert BadArt("not an art file");
        uint256 f = _u32(art, 4);
        uint256 layers = _u32(art, 8);
        if (f > 3) revert BadArt("flags");
        if (layers == 0 || layers > MAX_LAYERS) revert BadArt("layers");
        if (_u32(art, 12) != BOYS) revert BadArt("not 512 combinations");
        (uint256 vbAt, uint256 vbLen) = (_u32(art, 16), _u32(art, 20));
        (uint256 unAt, uint256 unLen) = (_u32(art, 24), _u32(art, 28));
        (uint256 lt, uint256 ct) = (_u32(art, 32), _u32(art, 36));
        _inBounds(length, vbAt, vbLen);
        _inBounds(length, lt, layers * ENTRY);
        _inBounds(length, ct, BOYS * layers);
        _inBounds(length, unAt, unLen);
        if (vbLen == 0 || vbLen > MAX_NAME) revert BadArt("viewBox");
        for (uint256 i; i < vbLen; ++i) {
            bytes1 ch = art[vbAt + i];
            if (!(ch == " " || ch == "." || ch == "-" || (ch >= "0" && ch <= "9"))) revert BadArt("viewBox");
        }

        uint256[] memory counts = new uint256[](layers);
        bytes32[] memory layerNames = new bytes32[](layers);
        for (uint256 l; l < layers; ++l) {
            uint256 e = lt + l * ENTRY;
            _name(art, _u32(art, e), _u32(art, e + 4));
            // "State" and "Revealed" are traits this contract adds; a layer can't take them, and two
            // layers can't share a name (compared without case, as marketplaces may).
            bytes32 h = _lowerHash(art, _u32(art, e), _u32(art, e + 4));
            if (h == keccak256("state") || h == keccak256("revealed")) revert BadArt("reserved layer name");
            for (uint256 k; k < l; ++k) {
                if (layerNames[k] == h) revert BadArt("two layers with one name");
            }
            layerNames[l] = h;
            uint256 count = _u32(art, e + 8);
            uint256 table = _u32(art, e + 12);
            if (count == 0 || count > 256) revert BadArt("pieces");
            _inBounds(length, table, count * ENTRY);
            for (uint256 p; p < count; ++p) {
                uint256 pe = table + p * ENTRY;
                _name(art, _u32(art, pe), _u32(art, pe + 4));
                _inBounds(length, _u32(art, pe + 8), _u32(art, pe + 12));
            }
            counts[l] = count;
        }
        for (uint256 b; b < BOYS; ++b) {
            for (uint256 l; l < layers; ++l) {
                if (uint8(art[ct + b * layers + l]) >= counts[l]) revert BadArt("combination");
            }
        }
        if (f & FLAG_MIST != 0) {
            if (unLen != layers) revert BadArt("unrevealed combination");
            for (uint256 l; l < layers; ++l) {
                if (uint8(art[unAt + l]) >= counts[l]) revert BadArt("unrevealed combination");
            }
        } else if (unLen == 0) {
            revert BadArt("unrevealed picture");
        }

        chunks = chunks_;
        artHash = artHash_;
        artLength = length;
        chunkSize = chunkSize_;
        layerCount = layers;
        flags = f;
        (viewBoxAt, viewBoxLength, unrevealedAt, unrevealedLength, layerTable, comboTable) =
            (vbAt, vbLen, unAt, unLen, lt, ct);
    }

    // ------------------------------------------------------------------ IQuantumBoysRenderer

    function tokenURI(uint256 id, bytes32 revealSeed, bool isSealed) external view returns (string memory) {
        return string.concat("data:application/json;base64,", Base64.encode(bytes(metadata(id, revealSeed, isSealed))));
    }

    // ------------------------------------------------------------------ reading

    /// The JSON that tokenURI encodes.
    function metadata(uint256 id, bytes32 revealSeed, bool isSealed) public view returns (string memory) {
        _checkId(id);
        bool revealed = revealSeed != 0;
        bytes memory combo = revealed ? _combo(comboOf(id, revealSeed)) : bytes("");
        bytes memory art = revealed ? _drawing(combo) : _unrevealed();
        bool mist = !revealed && flags & FLAG_MIST != 0;
        return string.concat(
            '{"name":"Quantum Boy #',
            id.toString(),
            '","description":"',
            DESCRIPTION,
            '","image":"data:image/svg+xml;base64,',
            Base64.encode(bytes(_svg(art, isSealed, mist, false))),
            revealed && !isSealed
                ? string.concat('","animation_url":"data:text/html;base64,', Base64.encode(bytes(_page(id, art))))
                : "",
            '","attributes":',
            revealed ? _attributes(combo, isSealed) : _hiddenAttributes(isSealed),
            "}"
        );
    }

    /// The picture: what marketplaces and wallets show.
    function svg(uint256 id, bytes32 revealSeed, bool isSealed) external view returns (string memory) {
        _checkId(id);
        if (revealSeed == 0) return _svg(_unrevealed(), isSealed, flags & FLAG_MIST != 0, false);
        return _svg(_drawing(_combo(comboOf(id, revealSeed))), isSealed, false, false);
    }

    /// The hover page of a revealed dormant Boy (its animation_url).
    function page(uint256 id, bytes32 revealSeed) external view returns (string memory) {
        _checkId(id);
        if (revealSeed == 0) revert NoSuchBoy();
        return _page(id, _drawing(_combo(comboOf(id, revealSeed))));
    }

    /// Which of the 512 combinations Boy `id` has once `revealSeed` is known.
    function comboOf(uint256 id, bytes32 revealSeed) public pure returns (uint256) {
        _checkId(id);
        uint256 offset = uint256(keccak256(abi.encode(revealSeed, "QuantumBoys/v2:art-offset"))) % BOYS;
        return (id - 1 + offset) % BOYS;
    }

    /// The layer names and the piece names of combination `index`.
    function pieces(uint256 index) external view returns (string[] memory layers, string[] memory names) {
        if (index >= BOYS) revert NoSuchBoy();
        bytes memory combo = _combo(index);
        layers = new string[](layerCount);
        names = new string[](layerCount);
        for (uint256 l; l < layerCount; ++l) {
            (layers[l], names[l]) = _names(l, uint8(combo[l]));
        }
    }

    /// True when the art is the stand-in (the deploy script refuses it on mainnet).
    function standIn() external view returns (bool) {
        return flags & FLAG_STAND_IN != 0;
    }

    function chunkCount() external view returns (uint256) {
        return chunks.length;
    }

    // ------------------------------------------------------------------ drawing

    /// The art exactly as its layers draw it, in its own viewport (its own viewBox) on a 1000-unit
    /// square, with nothing added. Dormant Boys are drawn through a grey filter (their hover page
    /// shows the colours); before the reveal, art without an unrevealed picture shows its most
    /// common Boy blurred.
    function _svg(bytes memory art, bool isSealed, bool mist, bool forPage) internal view returns (string memory) {
        bool grey = !isSealed && !forPage;
        return string.concat(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 1000" width="1000" height="1000">',
            _pick(grey, '<defs><filter id="qb-grey"><feColorMatrix type="saturate" values="0"/></filter></defs><g filter="url(#qb-grey)">', ""),
            _pick(
                mist,
                '<defs><filter id="qb-mist" x="-5%" y="-5%" width="110%" height="110%"><feGaussianBlur stdDeviation="30"/></filter></defs><g filter="url(#qb-mist)">',
                ""
            ),
            '<svg viewBox="',
            string(_read(viewBoxAt, viewBoxLength)),
            '" width="1000" height="1000">',
            string(art),
            "</svg>",
            _pick(mist, "</g>", ""),
            _pick(grey, "</g>", ""),
            "</svg>"
        );
    }

    /// The Boy in grey; hover over it, or tap it, for its colours. Plain HTML and CSS, no script.
    /// The page's first line after the charset is a Content-Security-Policy: the browser is told to
    /// run no script, load nothing from anywhere but the page itself, and send no form, whatever
    /// the art holds. (The art builder refuses such art; this is the same promise, kept on chain.)
    function _page(uint256 id, bytes memory art) internal view returns (string memory) {
        return string.concat(
            '<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="',
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'",
            '"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Quantum Boy #',
            id.toString(),
            "</title><style>html,body{margin:0;height:100%;overflow:hidden}",
            "body{display:flex;align-items:center;justify-content:center}#c{display:none}",
            "label{display:block;width:100vmin;height:100vmin;cursor:pointer;-webkit-tap-highlight-color:transparent}",
            "svg{display:block;width:100%;height:100%;filter:grayscale(1);transition:filter .6s}",
            "label:hover svg,#c:checked+label svg{filter:none}",
            '</style></head><body><input type="checkbox" id="c"><label for="c" title="Dormant: hover or tap to see the colours">',
            _svg(art, false, false, true),
            "</label></body></html>"
        );
    }

    // ------------------------------------------------------------------ metadata

    function _attributes(bytes memory combo, bool isSealed) internal view returns (string memory out) {
        out = string.concat('[{"trait_type":"State","value":"', _pick(isSealed, "Sealed", "Dormant"), '"}');
        for (uint256 l; l < layerCount; ++l) {
            (string memory layer, string memory name) = _names(l, uint8(combo[l]));
            out = string.concat(out, ',{"trait_type":"', layer, '","value":"', name, '"}');
        }
        out = string.concat(out, "]");
    }

    function _hiddenAttributes(bool isSealed) internal pure returns (string memory) {
        return string.concat(
            '[{"trait_type":"State","value":"',
            _pick(isSealed, "Sealed", "Dormant"),
            '"},{"trait_type":"Revealed","value":"No"}]'
        );
    }

    // ------------------------------------------------------------------ the art file

    function _combo(uint256 index) internal view returns (bytes memory) {
        return _read(comboTable + index * layerCount, layerCount);
    }

    function _unrevealed() internal view returns (bytes memory) {
        if (flags & FLAG_MIST != 0) return _drawing(_read(unrevealedAt, unrevealedLength));
        return _read(unrevealedAt, unrevealedLength);
    }

    /// The combination's pieces, back to front, copied straight from the data contracts into one
    /// buffer.
    function _drawing(bytes memory combo) internal view returns (bytes memory out) {
        uint256 n = layerCount;
        uint256[] memory pos = new uint256[](n);
        uint256[] memory len = new uint256[](n);
        uint256 total;
        for (uint256 l; l < n; ++l) {
            bytes memory e = _read(_pieceTable(l) + uint256(uint8(combo[l])) * ENTRY, ENTRY);
            (pos[l], len[l]) = (_u32(e, 8), _u32(e, 12));
            total += len[l];
        }
        out = new bytes(total);
        uint256 dst;
        assembly ("memory-safe") {
            dst := add(out, 0x20)
        }
        for (uint256 l; l < n; ++l) {
            _copy(pos[l], len[l], dst);
            dst += len[l];
        }
    }

    function _names(uint256 layer, uint256 piece) internal view returns (string memory, string memory) {
        bytes memory le = _read(layerTable + layer * ENTRY, ENTRY);
        bytes memory pe = _read(_u32(le, 12) + piece * ENTRY, ENTRY);
        return (string(_read(_u32(le, 0), _u32(le, 4))), string(_read(_u32(pe, 0), _u32(pe, 4))));
    }

    function _pieceTable(uint256 layer) internal view returns (uint256) {
        return _u32(_read(layerTable + layer * ENTRY + 12, 4), 0);
    }

    function _read(uint256 pos, uint256 len) internal view returns (bytes memory out) {
        out = new bytes(len);
        uint256 dst;
        assembly ("memory-safe") {
            dst := add(out, 0x20)
        }
        _copy(pos, len, dst);
    }

    /// Copies `len` bytes of the art file, from `at`, to memory at `dst`, across data contracts.
    function _copy(uint256 pos, uint256 len, uint256 dst) internal view {
        uint256 size = chunkSize;
        while (len != 0) {
            uint256 i = pos / size;
            uint256 within = pos % size;
            uint256 n = size - within;
            if (n > len) n = len;
            address c = chunks[i];
            assembly ("memory-safe") {
                extcodecopy(c, dst, add(within, 1), n)
            }
            pos += n;
            dst += n;
            len -= n;
        }
    }

    // ------------------------------------------------------------------ helpers

    function _checkId(uint256 id) internal pure {
        if (id == 0 || id > BOYS) revert NoSuchBoy();
    }

    function _u32(bytes memory b, uint256 pos) internal pure returns (uint256) {
        return uint32(bytes4(_at(b, pos, 4)));
    }

    /// b[at..at+n) as a left-aligned word (n <= 32); reverts past the end.
    function _at(bytes memory b, uint256 pos, uint256 n) internal pure returns (bytes32 w) {
        if (pos + n > b.length) revert BadArt("out of bounds");
        assembly ("memory-safe") {
            w := mload(add(add(b, 0x20), pos))
        }
        w &= ~bytes32(type(uint256).max >> (n * 8));
    }

    function _inBounds(uint256 length, uint256 pos, uint256 n) internal pure {
        if (pos > length || n > length - pos) revert BadArt("out of bounds");
    }

    /// Names go into JSON as they are, so they must not need escaping.
    function _name(bytes memory art, uint256 pos, uint256 n) internal pure {
        _inBounds(art.length, pos, n);
        if (n == 0 || n > MAX_NAME) revert BadArt("name length");
        for (uint256 i; i < n; ++i) {
            bytes1 ch = art[pos + i];
            if (ch < 0x20 || ch > 0x7e || ch == '"' || ch == "\\" || ch == "<" || ch == ">") revert BadArt("name");
        }
    }

    function _lowerHash(bytes memory art, uint256 pos, uint256 n) internal pure returns (bytes32) {
        bytes memory s = new bytes(n);
        for (uint256 i; i < n; ++i) {
            bytes1 ch = art[pos + i];
            s[i] = ch >= "A" && ch <= "Z" ? bytes1(uint8(ch) + 32) : ch;
        }
        return keccak256(s);
    }

    /// Solidity's `?:` won't choose between string literals of different lengths.
    function _pick(bool cond, string memory a, string memory b) internal pure returns (string memory) {
        return cond ? a : b;
    }
}
