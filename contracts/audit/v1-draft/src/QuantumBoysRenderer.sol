// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {IQuantumBoysRenderer} from "./interfaces/IQuantumBoysRenderer.sol";

/// @title  Quantum Boys renderer (PLACEHOLDER ART)
/// @notice Fully on-chain SVG. The drawing here is a stand-in to show the mechanics:
///           - unsealed Boys are grey, with dashed outlines ("dormant")
///           - sealed Boys get their colour, a glow, and 8 crystal shards placed by the Seal's key
///           - 4 diamonds on the chest are the canary rungs; a fallen rung turns red, and each
///             fallen rung tints the whole picture a little redder
///         Swap in the final art before deploy: the Boy contract cannot change its renderer later.
contract QuantumBoysRenderer is IQuantumBoysRenderer {
    using Strings for uint256;

    string internal constant DESCRIPTION =
        "Quantum Boys. Sealed Boys move only with a post-quantum (Falcon-512) signature, checked on Ethereum.";
    string internal constant FALLEN_RED = "#ff5a36";

    struct Traits {
        uint256 hue; // 0..359
        uint256 eyes; // Dots, Visor, Slits, Qubit
        uint256 mouth; // Flat, Smile, Open
        uint256 head; // Boxy, Round
        uint256 tilt; // orbit angle, 0..179
    }

    struct Style {
        string line; // outline and features
        string fill; // body fill
        string dash; // extra attribute for dormant outlines
        string off; // a standing canary diamond
    }

    function traits(bytes32 seed) public pure returns (Traits memory t) {
        t.hue = uint256(uint8(seed[0])) * 360 / 256;
        t.eyes = uint8(seed[1]) % 4;
        t.mouth = uint8(seed[2]) % 3;
        t.head = uint8(seed[3]) % 2;
        t.tilt = uint8(seed[4]) % 180;
    }

    function tokenURI(uint256 id, bytes32 seed, bool isSealed, bytes32 sealKey, uint256 fallenMask)
        external
        pure
        returns (string memory)
    {
        string memory image = svg(id, seed, isSealed, sealKey, fallenMask);
        string memory json = string.concat(
            '{"name":"Quantum Boy #',
            id.toString(),
            '","description":"',
            DESCRIPTION,
            '","image":"data:image/svg+xml;base64,',
            Base64.encode(bytes(image)),
            '","attributes":',
            _attributes(traits(seed), isSealed, fallenMask),
            "}"
        );
        return string.concat("data:application/json;base64,", Base64.encode(bytes(json)));
    }

    function svg(uint256 id, bytes32 seed, bool isSealed, bytes32 sealKey, uint256 fallenMask)
        public
        pure
        returns (string memory)
    {
        Traits memory t = traits(seed);
        Style memory s = _style(t.hue, isSealed);
        return string.concat(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">',
            '<defs><filter id="g" x="-50%" y="-50%" width="200%" height="200%">',
            '<feGaussianBlur stdDeviation="18"/></filter></defs>',
            '<rect width="512" height="512" fill="#0b0d12"/>',
            isSealed ? _aura(t.hue, s, sealKey) : "",
            _orbit(t.tilt, s),
            _body(t, s),
            _face(t, s),
            _chest(fallenMask, s),
            _label(id, isSealed, s),
            _tint(fallenMask),
            "</svg>"
        );
    }

    // ------------------------------------------------------------------ pieces

    function _style(uint256 hue, bool isSealed) internal pure returns (Style memory s) {
        if (isSealed) {
            s.line = _hsl(hue, 85, 64);
            s.fill = _hsl(hue, 45, 16);
            s.dash = "";
            s.off = _hsl(hue, 70, 42);
        } else {
            s.line = "#8a8f98";
            s.fill = "#1b1e25";
            s.dash = ' stroke-dasharray="9 7"';
            s.off = "#4a4f58";
        }
    }

    /// Glow plus 8 crystal shards whose places and sizes come from the Seal's key hash.
    function _aura(uint256 hue, Style memory s, bytes32 sealKey) internal pure returns (string memory out) {
        out = string.concat(
            '<circle cx="256" cy="228" r="150" fill="', s.line, '" opacity="0.28" filter="url(#g)"/>'
        );
        for (uint256 i; i < 8; ++i) {
            uint256 cx = 80 + uint256(uint8(sealKey[i * 3])) * 352 / 255;
            uint256 cy = 80 + uint256(uint8(sealKey[i * 3 + 1])) * 352 / 255;
            uint256 r = 22 + uint256(uint8(sealKey[i * 3 + 2])) % 48;
            out = string.concat(
                out,
                '<polygon points="',
                _pts(cx, cy, r),
                '" fill="',
                _hsl((hue + i * 15) % 360, 80, 60),
                '" opacity="0.4" stroke="',
                s.line,
                '" stroke-width="1.5"/>'
            );
        }
    }

    function _orbit(uint256 tilt, Style memory s) internal pure returns (string memory) {
        string memory rot = string.concat(' transform="rotate(', tilt.toString(), ' 256 225)"');
        return string.concat(
            '<ellipse cx="256" cy="225" rx="200" ry="56" fill="none" stroke="',
            s.line,
            '" stroke-width="3" opacity="0.6"',
            s.dash,
            rot,
            '/><circle cx="456" cy="225" r="8" fill="',
            s.line,
            '"',
            rot,
            "/>"
        );
    }

    function _body(Traits memory t, Style memory s) internal pure returns (string memory) {
        string memory paint = string.concat(' fill="', s.fill, '" stroke="', s.line, '" stroke-width="5"', s.dash);
        string memory head = t.head == 0
            ? string.concat('<rect x="146" y="118" width="220" height="200" rx="30"', paint, "/>")
            : string.concat('<circle cx="256" cy="220" r="108"', paint, "/>");
        string memory antennaTop = t.head == 0 ? "118" : "112";
        return string.concat(
            '<line x1="256" y1="',
            antennaTop,
            '" x2="256" y2="84" stroke="',
            s.line,
            '" stroke-width="5"/><circle cx="256" cy="76" r="10" fill="',
            s.line,
            '"/><rect x="231" y="316" width="50" height="26"',
            paint,
            '/><rect x="166" y="338" width="180" height="134" rx="26"',
            paint,
            "/>",
            head
        );
    }

    function _face(Traits memory t, Style memory s) internal pure returns (string memory) {
        return string.concat(_eyes(t.eyes, s.line), _mouth(t.mouth, s.line));
    }

    function _eyes(uint256 kind, string memory c) internal pure returns (string memory) {
        if (kind == 0) {
            return string.concat(
                '<circle cx="211" cy="212" r="15" fill="', c, '"/><circle cx="301" cy="212" r="15" fill="', c, '"/>'
            );
        }
        if (kind == 1) return string.concat('<rect x="181" y="194" width="150" height="36" rx="18" fill="', c, '"/>');
        if (kind == 2) {
            return string.concat(
                '<rect x="184" y="206" width="54" height="11" rx="5" fill="',
                c,
                '"/><rect x="274" y="206" width="54" height="11" rx="5" fill="',
                c,
                '"/>'
            );
        }
        return string.concat(_qubit(211, c), _qubit(301, c));
    }

    function _qubit(uint256 x, string memory c) internal pure returns (string memory) {
        string memory cx = x.toString();
        return string.concat(
            '<circle cx="',
            cx,
            '" cy="212" r="19" fill="none" stroke="',
            c,
            '" stroke-width="4"/><ellipse cx="',
            cx,
            '" cy="212" rx="19" ry="6" fill="none" stroke="',
            c,
            '" stroke-width="2"/><circle cx="',
            (x + 7).toString(),
            '" cy="205" r="5" fill="',
            c,
            '"/>'
        );
    }

    function _mouth(uint256 kind, string memory c) internal pure returns (string memory) {
        if (kind == 0) {
            return string.concat(
                '<line x1="224" y1="272" x2="288" y2="272" stroke="', c, '" stroke-width="7" stroke-linecap="round"/>'
            );
        }
        if (kind == 1) {
            return string.concat(
                '<path d="M220 262 Q256 296 292 262" fill="none" stroke="',
                c,
                '" stroke-width="7" stroke-linecap="round"/>'
            );
        }
        return string.concat('<ellipse cx="256" cy="274" rx="22" ry="13" fill="', c, '"/>');
    }

    /// The canary: four diamonds, rung 1 on the left. Red once fallen.
    function _chest(uint256 fallenMask, Style memory s) internal pure returns (string memory out) {
        for (uint256 i; i < 4; ++i) {
            bool fell = fallenMask & (1 << i) != 0;
            out = string.concat(
                out, '<polygon points="', _pts(211 + i * 30, 400, 12), '" fill="', _pick(fell, FALLEN_RED, s.off), '"/>'
            );
        }
        out = string.concat(
            out,
            '<text x="256" y="440" text-anchor="middle" font-family="monospace" font-size="11" fill="',
            s.off,
            '">CANARY</text>'
        );
    }

    function _label(uint256 id, bool isSealed, Style memory s) internal pure returns (string memory) {
        return string.concat(
            '<text x="24" y="494" font-family="monospace" font-size="18" fill="#c9ced6">QUANTUM BOY #',
            id.toString(),
            '</text><text x="488" y="494" text-anchor="end" font-family="monospace" font-size="18" fill="',
            _pick(isSealed, s.line, "#6b7079"),
            '">',
            _pick(isSealed, "SEALED", "DORMANT"),
            "</text>"
        );
    }

    /// Each fallen rung tints the picture a little redder.
    function _tint(uint256 fallenMask) internal pure returns (string memory) {
        uint256 n = _fallenCount(fallenMask);
        if (n == 0) return "";
        uint256 pct = n * 6; // 6, 12, 18, 24
        return string.concat(
            '<rect width="512" height="512" fill="',
            FALLEN_RED,
            '" opacity="0.',
            _pick(pct < 10, "0", ""),
            pct.toString(),
            '"/>'
        );
    }

    // ------------------------------------------------------------------ metadata

    function _attributes(Traits memory t, bool isSealed, uint256 fallenMask) internal pure returns (string memory) {
        return string.concat(
            '[{"trait_type":"State","value":"',
            _pick(isSealed, "Sealed", "Dormant"),
            '"},{"trait_type":"Head","value":"',
            _pick(t.head == 0, "Boxy", "Round"),
            '"},{"trait_type":"Eyes","value":"',
            _eyesName(t.eyes),
            '"},{"trait_type":"Mouth","value":"',
            _mouthName(t.mouth),
            '"},{"trait_type":"Hue","display_type":"number","value":',
            t.hue.toString(),
            '},{"trait_type":"Orbit","display_type":"number","value":',
            t.tilt.toString(),
            '},{"trait_type":"Canary Rungs Fallen","display_type":"number","value":',
            _fallenCount(fallenMask).toString(),
            "}]"
        );
    }

    function _eyesName(uint256 kind) internal pure returns (string memory) {
        if (kind == 0) return "Dots";
        if (kind == 1) return "Visor";
        if (kind == 2) return "Slits";
        return "Qubit";
    }

    function _mouthName(uint256 kind) internal pure returns (string memory) {
        if (kind == 0) return "Flat";
        if (kind == 1) return "Smile";
        return "Open";
    }

    // ------------------------------------------------------------------ helpers

    function _fallenCount(uint256 fallenMask) internal pure returns (uint256 n) {
        for (uint256 i; i < 4; ++i) {
            if (fallenMask & (1 << i) != 0) ++n;
        }
    }

    /// A diamond: top, right, bottom, left. Width is half the height.
    function _pts(uint256 cx, uint256 cy, uint256 r) internal pure returns (string memory) {
        uint256 h = r / 2;
        return string.concat(
            cx.toString(),
            ",",
            (cy - r).toString(),
            " ",
            (cx + h).toString(),
            ",",
            cy.toString(),
            " ",
            cx.toString(),
            ",",
            (cy + r).toString(),
            " ",
            (cx - h).toString(),
            ",",
            cy.toString()
        );
    }

    function _hsl(uint256 h, uint256 s, uint256 l) internal pure returns (string memory) {
        return string.concat("hsl(", h.toString(), ",", s.toString(), "%,", l.toString(), "%)");
    }

    /// Solidity's `?:` won't choose between string literals of different lengths.
    function _pick(bool cond, string memory a, string memory b) internal pure returns (string memory) {
        return cond ? a : b;
    }
}
