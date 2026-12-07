// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {IQuantumBoysRenderer} from "../../../src/interfaces/IQuantumBoysRenderer.sol";

/// TEST FIXTURES for the renderer acceptance harness. None of this is the final art.
///
///   - SSTORE2Lite / BufferedPixelRenderer: the shape the final pixel art will probably take
///     (layered 32x32 palette-indexed sprites in immutable data contracts). It is written to pass.
///   - NaivePixelRenderer: same data, but builds the SVG with string.concat in a loop, the usual
///     first draft of a pixel renderer. It must FAIL the gas budget.
///   - MutablePointerRenderer, ExternalCallRenderer, QuirkyRenderer: each breaks one rule.

/// Data contracts: runtime code = 0x00 (STOP) ++ data, so the data can be read with EXTCODECOPY
/// but never executed. The address is fixed when the renderer is built (immutable).
library SSTORE2Lite {
    function write(bytes memory data) internal returns (address pointer) {
        bytes memory runtime = abi.encodePacked(hex"00", data);
        // 10-byte header: PUSH2 len, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN
        bytes memory init = abi.encodePacked(hex"61", uint16(runtime.length), hex"80600a3d393df3", runtime);
        assembly {
            pointer := create(0, add(init, 0x20), mload(init))
        }
        require(pointer != address(0) && pointer.code.length == runtime.length, "SSTORE2 write failed");
    }

    function read(address pointer, uint256 start, uint256 len) internal view returns (bytes memory out) {
        out = new bytes(len);
        assembly {
            extcodecopy(pointer, add(out, 0x20), add(start, 1), len)
        }
    }
}

/// Builds pseudo pixel-art layers: 32x32 palette indices (0 = transparent).
/// Layer variants: 2 bodies, 4 heads, 4 eyes -> 10 maps of 1024 bytes.
library FakeArt {
    uint256 internal constant W = 32;

    function maps() internal pure returns (bytes memory d) {
        d = new bytes(10 * 1024);
        for (uint256 v; v < 10; ++v) {
            for (uint256 y; y < W; ++y) {
                for (uint256 x; x < W; ++x) {
                    uint8 c;
                    if (v < 2) {
                        // body: a torso block with a little texture
                        if (y >= 18 && x >= 8 && x < 24) c = uint8(2 + v + ((x * 7 + y * 3) % 3 == 0 ? 1 : 0));
                    } else if (v < 6) {
                        // head: different silhouettes
                        uint256 k = v - 2;
                        if (y >= 4 + k && y < 18 && x >= 9 - k && x < 23 + (k % 2)) c = uint8(5 + k + ((x + y) % 5 == 0 ? 4 : 0));
                    } else {
                        // eyes / visor
                        uint256 k = v - 6;
                        if (y >= 9 && y < 11 + (k % 2) && x >= 11 && x < 21 && (k != 0 || x % 3 != 0)) c = uint8(12 + k);
                    }
                    d[v * 1024 + y * W + x] = bytes1(c);
                }
            }
        }
    }

    function palette() internal pure returns (bytes memory) {
        return hex"000000" hex"1b1e25" hex"6b7079" hex"8a8f98" hex"c9ced6" hex"3a6ea5" hex"a5523a"
            hex"3aa55e" hex"a53a8e" hex"d4c15a" hex"2b2b2b" hex"ffffff" hex"ff5a36" hex"36c3ff" hex"9cff36" hex"ff36d7";
    }
}

/// Shared logic for the two pixel renderers: same traits, same pixels, different string building.
abstract contract PixelRendererBase is IQuantumBoysRenderer {
    using Strings for uint256;

    address public immutable data; // 10 x 1024 palette-index maps
    address public immutable pal; // 16 x RGB

    bytes16 internal constant HEX = "0123456789abcdef";

    constructor(address data_, address pal_) {
        data = data_;
        pal = pal_;
    }

    function _traits(bytes32 seed) internal pure returns (uint256 body, uint256 head, uint256 eyes, uint256 bg) {
        body = uint8(seed[0]) % 2;
        head = uint8(seed[1]) % 4;
        eyes = uint8(seed[2]) % 4;
        bg = uint8(seed[3]) % 8;
    }

    /// Topmost non-transparent palette index for every pixel.
    function _pixels(bytes32 seed) internal view returns (bytes memory px) {
        (uint256 body, uint256 head, uint256 eyes,) = _traits(seed);
        bytes memory b = SSTORE2Lite.read(data, body * 1024, 1024);
        bytes memory h = SSTORE2Lite.read(data, (2 + head) * 1024, 1024);
        bytes memory e = SSTORE2Lite.read(data, (6 + eyes) * 1024, 1024);
        px = new bytes(1024);
        for (uint256 i; i < 1024; ++i) {
            bytes1 c = e[i] != 0 ? e[i] : h[i] != 0 ? h[i] : b[i];
            px[i] = c;
        }
    }

    function _color(bytes memory p, uint256 idx, bool sealed_) internal pure returns (bytes memory c) {
        c = new bytes(7);
        c[0] = "#";
        for (uint256 k; k < 3; ++k) {
            uint8 v = uint8(p[idx * 3 + k]);
            if (!sealed_) v = uint8((uint256(v) + 2 * 128) / 3); // dormant: washed-out grey-ish
            c[1 + 2 * k] = HEX[v >> 4];
            c[2 + 2 * k] = HEX[v & 15];
        }
    }

    function _attributes(bytes32 seed, bool sealed_, uint256 fallenMask) internal pure returns (string memory) {
        (uint256 body, uint256 head, uint256 eyes, uint256 bg) = _traits(seed);
        uint256 n;
        for (uint256 i; i < 4; ++i) {
            if (fallenMask & (1 << i) != 0) ++n;
        }
        return string.concat(
            '[{"trait_type":"State","value":"',
            sealed_ ? "Sealed" : "Dormant",
            '"},{"trait_type":"Body","value":"B',
            body.toString(),
            '"},{"trait_type":"Head","value":"H',
            head.toString(),
            '"},{"trait_type":"Eyes","value":"E',
            eyes.toString(),
            '"},{"trait_type":"Background","value":"G',
            bg.toString(),
            '"},{"trait_type":"Canary Rungs Fallen","display_type":"number","value":',
            n.toString(),
            "}]"
        );
    }

    function _svg(bytes32 seed, bool sealed_, bytes32 sealKey, uint256 fallenMask)
        internal
        view
        virtual
        returns (bytes memory);

    function tokenURI(uint256 id, bytes32 seed, bool sealed_, bytes32 sealKey, uint256 fallenMask)
        external
        view
        returns (string memory)
    {
        bytes memory image = _svg(seed, sealed_, sealKey, fallenMask);
        bytes memory json = abi.encodePacked(
            '{"name":"Quantum Boy #',
            id.toString(),
            '","description":"Fixture pixel Boy.","image":"data:image/svg+xml;base64,',
            Base64.encode(image),
            '","attributes":',
            _attributes(seed, sealed_, fallenMask),
            "}"
        );
        return string.concat("data:application/json;base64,", Base64.encode(json));
    }
}

/// Writes into one preallocated buffer and merges horizontal runs. Passes the budget.
contract BufferedPixelRenderer is PixelRendererBase {
    using Strings for uint256;

    constructor(address data_, address pal_) PixelRendererBase(data_, pal_) {}

    function _append(bytes memory buf, uint256 len, bytes memory s) private pure returns (uint256) {
        assembly {
            mcopy(add(add(buf, 0x20), len), add(s, 0x20), mload(s))
        }
        return len + s.length;
    }

    function _svg(bytes32 seed, bool sealed_, bytes32, uint256 fallenMask) internal view override returns (bytes memory buf) {
        bytes memory px = _pixels(seed);
        bytes memory p = SSTORE2Lite.read(pal, 0, 48);
        (,,, uint256 bg) = _traits(seed);
        buf = new bytes(80_000);
        uint256 n = _append(buf, 0, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="512" height="512" shape-rendering="crispEdges"><rect width="32" height="32" fill="');
        n = _append(buf, n, _color(p, 1 + bg % 4, sealed_));
        n = _append(buf, n, '"/>');
        for (uint256 y; y < 32; ++y) {
            uint256 x;
            while (x < 32) {
                uint8 c = uint8(px[y * 32 + x]);
                uint256 run = 1;
                while (x + run < 32 && uint8(px[y * 32 + x + run]) == c) ++run;
                if (c != 0) {
                    n = _append(buf, n, abi.encodePacked('<rect x="', x.toString(), '" y="', y.toString(), '" width="', run.toString(), '" height="1" fill="'));
                    n = _append(buf, n, _color(p, c, sealed_));
                    n = _append(buf, n, '"/>');
                }
                x += run;
            }
        }
        for (uint256 i; i < 4; ++i) {
            if (fallenMask & (1 << i) != 0) {
                n = _append(buf, n, abi.encodePacked('<rect x="', (2 + i * 3).toString(), '" y="29" width="2" height="2" fill="#ff5a36"/>'));
            }
        }
        n = _append(buf, n, "</svg>");
        assembly {
            mstore(buf, n)
        }
    }
}

/// Same pixels, built one pixel at a time with string.concat: memory grows quadratically.
contract NaivePixelRenderer is PixelRendererBase {
    using Strings for uint256;

    constructor(address data_, address pal_) PixelRendererBase(data_, pal_) {}

    function _svg(bytes32 seed, bool sealed_, bytes32, uint256) internal view override returns (bytes memory) {
        bytes memory px = _pixels(seed);
        bytes memory p = SSTORE2Lite.read(pal, 0, 48);
        string memory out = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="512" height="512" shape-rendering="crispEdges">';
        for (uint256 i; i < 1024; ++i) {
            uint8 c = uint8(px[i]);
            if (c == 0) continue;
            out = string.concat(
                out,
                '<rect x="',
                (i % 32).toString(),
                '" y="',
                (i / 32).toString(),
                '" width="1" height="1" fill="',
                string(_color(p, c, sealed_)),
                '"/>'
            );
        }
        return bytes(string.concat(out, "</svg>"));
    }
}

/// The usual "upload the art after deploy, lock it later" pattern: an owner-settable pointer.
contract MutablePointerRenderer is IQuantumBoysRenderer {
    address public owner = msg.sender;
    IQuantumBoysRenderer public art; // mutable data pointer

    constructor(IQuantumBoysRenderer art_) {
        art = art_;
    }

    function setArt(IQuantumBoysRenderer art_) external {
        require(msg.sender == owner, "owner");
        art = art_;
    }

    function tokenURI(uint256 id, bytes32 seed, bool s, bytes32 k, uint256 m) external view returns (string memory) {
        return art.tokenURI(id, seed, s, k, m);
    }
}

/// Immutable, but reads its picture from another contract through a call.
contract ExternalCallRenderer is IQuantumBoysRenderer {
    IQuantumBoysRenderer public immutable art;

    constructor(IQuantumBoysRenderer art_) {
        art = art_;
    }

    function tokenURI(uint256 id, bytes32 seed, bool s, bytes32 k, uint256 m) external view returns (string memory) {
        return art.tokenURI(id, seed, s, k, m);
    }
}

/// A small, valid renderer with one switchable defect, to prove each harness check bites.
contract QuirkyRenderer is IQuantumBoysRenderer {
    using Strings for uint256;

    uint256 public constant OK = 0;
    uint256 public constant CLOCK = 1; // reads block.timestamp
    uint256 public constant REVERT_ALL_FALLEN = 2; // reverts when sealed and all 4 rungs fell
    uint256 public constant BAD_JSON = 3; // unescaped quote in the description
    uint256 public constant BAD_SVG = 4; // unclosed <g>
    uint256 public constant TRAIT_DRIFT = 5; // extra attribute only while sealed
    uint256 public constant KEY_TRAIT = 6; // a non-state trait chosen by the Seal key
    uint256 public constant SCRIPT = 7; // <script> in the SVG
    uint256 public constant REMOTE_IMAGE = 8; // pulls an image from the web
    uint256 public constant SEED_BYTE_REVERT = 9; // palette lookup out of bounds for seed[5] == 0xff

    uint256 public immutable quirk;

    constructor(uint256 quirk_) {
        quirk = quirk_;
    }

    function tokenURI(uint256 id, bytes32 seed, bool sealed_, bytes32 sealKey, uint256 mask)
        external
        view
        returns (string memory)
    {
        if (quirk == REVERT_ALL_FALLEN && sealed_ && mask == 0xF) revert("palette index out of range");
        if (quirk == SEED_BYTE_REVERT) {
            bytes memory pal = hex"0102030405";
            uint8 v = uint8(pal[uint8(seed[5]) / 51]); // 255 / 51 = 5: out of bounds
            v;
        }
        string memory body = string.concat(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#',
            _if(sealed_, "3a6ea5", "6b7079"),
            '"/>',
            _if(quirk == CLOCK, string.concat("<text>", block.timestamp.toString(), "</text>"), ""),
            _if(quirk == BAD_SVG, "<g>", ""),
            _if(quirk == SCRIPT, "<script>alert(1)</script>", ""),
            _if(quirk == REMOTE_IMAGE, '<image href="https://example.com/boy.png" width="10" height="10"/>', ""),
            "</svg>"
        );
        string memory attrs = string.concat(
            '[{"trait_type":"State","value":"',
            _if(sealed_, "Sealed", "Dormant"),
            '"},{"trait_type":"Eyes","value":"E',
            uint256(quirk == KEY_TRAIT && sealed_ ? uint8(sealKey[0]) % 4 : uint8(seed[0]) % 4).toString(),
            '"}',
            _if(quirk == TRAIT_DRIFT && sealed_, ',{"trait_type":"Crystal","value":"Yes"}', ""),
            ',{"trait_type":"Canary Rungs Fallen","display_type":"number","value":',
            _count(mask).toString(),
            "}]"
        );
        string memory json = string.concat(
            '{"name":"Quantum Boy #',
            id.toString(),
            '","description":"',
            _if(quirk == BAD_JSON, 'A "quoted" Boy', "A Boy"),
            '","image":"data:image/svg+xml;base64,',
            Base64.encode(bytes(body)),
            '","attributes":',
            attrs,
            "}"
        );
        return string.concat("data:application/json;base64,", Base64.encode(bytes(json)));
    }

    function _if(bool c, string memory a, string memory b) internal pure returns (string memory) {
        return c ? a : b;
    }

    function _count(uint256 mask) internal pure returns (uint256 n) {
        for (uint256 i; i < 4; ++i) {
            if (mask & (1 << i) != 0) ++n;
        }
    }
}
