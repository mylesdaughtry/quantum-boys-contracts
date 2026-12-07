// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {VmSafe} from "forge-std/Vm.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {QuantumBoysRenderer} from "../../src/QuantumBoysRenderer.sol";
import {IQuantumBoysRenderer} from "../../src/interfaces/IQuantumBoysRenderer.sol";
import {SSTORE2Lite, FakeArt, BufferedPixelRenderer} from "./fixtures/RendererFixtures.sol";

/// =============================================================================================
///  RENDERER ACCEPTANCE HARNESS
///
///  QuantumBoys takes its renderer as an immutable constructor argument. Whatever renderer is
///  passed at deploy is the art forever: there is no setter, no owner, no way to fix a bug, and
///  no way to answer a takedown. The 61 project tests only ever run the PLACEHOLDER renderer.
///  This harness is the gate the FINAL renderer must pass before the deploy script may use it.
///
///  To run it on the final art: copy `PlaceholderRendererAcceptance` at the bottom, return the
///  final renderer (and every data contract it reads) from `_deployRenderer()`, and fill in the
///  trait schema. Then `forge test --match-path test/acceptance/RendererAcceptance.t.sol`.
///
///  What it checks (each check is a public function so the self-test can prove it bites):
///    1. Code: renderer runtime <= 24,576 bytes (EIP-170); no CALL / CALLCODE / DELEGATECALL /
///       STATICCALL / CREATE / CREATE2 / SELFDESTRUCT opcodes (static scan); every declared data
///       contract is a non-executable SSTORE2-style blob (starts with 0x00), <= 24,576 bytes, and
///       is NOT an EIP-7702 delegated EOA (0xef0100...), whose "code" its key can change.
///    2. No revert: every id 1..512 x every fallenMask 0..15 x sealed/dormant, plus a sweep that
///       puts every value 0..255 in every byte of the seed and of the Seal key (renderers pick
///       traits from seed bytes, so this hits every table index at least once), plus fuzzing.
///    3. Well-formed output: data:application/json;base64 -> strict JSON (forge's serde parser)
///       with name / description / image / attributes; image is data:image/svg+xml;base64 ->
///       well-formed XML with an <svg xmlns="http://www.w3.org/2000/svg"> root; canonical base64;
///       no <script>, <foreignObject>, <iframe>, on* handlers, javascript:, CSS imports, url(http..),
///       or href to anything but #fragment / data:image (fully on-chain, nothing remote).
///    4. Gas: tokenURI <= GAS_BUDGET (2^24 = 16,777,216) on the worst case found, both called
///       directly and through QuantumBoys.tokenURI. 2^24 is the EIP-7825 per-transaction cap, so
///       anything above it can never be read by an on-chain caller; it also leaves 3x headroom
///       under the 50M default eth_call gas cap of geth/erigon/reth. (Marketplace indexers do not
///       publish limits; treat the budget as a ceiling, not a target.)
///    5. Purity: while rendering, no storage slot is read or written anywhere (so no pointer can
///       be swapped later: all data addresses must be immutables or constants), no call is made
///       to anything except precompiles and explicitly allowlisted code contracts, and code is
///       only read from declared data contracts.
///    6. Determinism: identical output under a different timestamp, block number, prevrandao,
///       basefee, chain id, coinbase, gas price, caller and gas limit.
///    7. Stable traits: the attribute list has exactly the declared trait_type names, in order,
///       for every state; traits not declared as state traits (e.g. State, Canary Rungs Fallen)
///       keep the same value whether the Boy is sealed or not, whatever the Seal key and
///       whatever the canary mask (rarity must come from the seed only).
///    8. Integration: through a real QuantumBoys (EOA holder, Seal holder, all 4 rungs fallen),
///       tokenURI equals the renderer's output for that state and stays under the budget.
/// =============================================================================================
abstract contract RendererAcceptanceBase is Base {
    uint256 internal constant EIP170 = 24_576;
    uint256 internal constant GAS_BUDGET = 1 << 24;

    error Reject(string what);

    struct Spec {
        string[] traitTypes; // exact order of trait_type names
        string[] stateTraits; // names allowed to change with sealed / key / mask
        address[] dataContracts; // SSTORE2-style blobs, read with EXTCODECOPY only
        address[] codeContracts; // other code the renderer may call (each must pass the same scan)
    }

    IQuantumBoysRenderer internal R;
    Spec internal S;
    uint256 internal worstGas;

    // --------------------------------------------------------------- 1. code

    function checkCode() public view {
        _checkRendererCode(address(R));
        for (uint256 i; i < S.codeContracts.length; ++i) {
            _checkRendererCode(S.codeContracts[i]);
        }
        for (uint256 i; i < S.dataContracts.length; ++i) {
            bytes memory c = S.dataContracts[i].code;
            if (c.length == 0) revert Reject("data contract has no code");
            if (c.length > EIP170) revert Reject("data contract over EIP-170");
            if (_isDelegation(c)) revert Reject("data pointer is an EIP-7702 delegated EOA (mutable)");
            if (c[0] != 0x00) revert Reject("data contract is executable (must start with STOP)");
        }
    }

    function _checkRendererCode(address a) internal view {
        bytes memory c = a.code;
        if (c.length == 0) revert Reject("renderer has no code");
        if (_isDelegation(c)) revert Reject("renderer is an EIP-7702 delegated EOA (art changeable by its key)");
        if (c.length > EIP170) revert Reject("renderer over EIP-170 (24,576 bytes)");
        (bool found, uint256 pos, uint8 op) = _forbiddenOpcode(c);
        if (found) {
            revert Reject(string.concat("forbidden opcode 0x", vm.toString(abi.encodePacked(op)), " at byte ", vm.toString(pos)));
        }
    }

    function _isDelegation(bytes memory c) internal pure returns (bool) {
        return c.length == 23 && c[0] == 0xef && c[1] == 0x01 && c[2] == 0x00;
    }

    /// Linear sweep that skips PUSH data and the CBOR metadata. The banned opcodes are all
    /// >= 0xf0, which no ASCII string constant can produce, so embedded text cannot trip it.
    /// (Binary constants embedded in the renderer's own code could: keep pixel data in data
    /// contracts.)
    function _forbiddenOpcode(bytes memory code) internal pure returns (bool, uint256, uint8) {
        uint256 end = code.length;
        if (end >= 2) {
            uint256 cl = (uint256(uint8(code[end - 2])) << 8) | uint8(code[end - 1]);
            if (cl > 0 && cl + 2 <= end) {
                uint8 h = uint8(code[end - 2 - cl]);
                if (h >= 0xa1 && h <= 0xa3) end = end - 2 - cl;
            }
        }
        for (uint256 i; i < end;) {
            uint8 o = uint8(code[i]);
            if (o == 0xf0 || o == 0xf1 || o == 0xf2 || o == 0xf4 || o == 0xf5 || o == 0xfa || o == 0xff) {
                return (true, i, o);
            }
            if (o >= 0x60 && o <= 0x7f) i += o - 0x5f;
            ++i;
        }
        return (false, 0, 0);
    }

    // --------------------------------------------------------------- 2. no revert

    /// Runs with exactly GAS_BUDGET gas, so "no revert" also means "fits the budget".
    function checkNoRevert(uint256 id, bytes32 seed, bool sealed_, bytes32 key, uint256 mask) public view {
        if (gasleft() < GAS_BUDGET + GAS_BUDGET / 32) revert Reject("harness itself ran low on gas: raise gas_limit");
        try R.tokenURI{gas: GAS_BUDGET}(id, seed, sealed_, sealed_ ? key : bytes32(0), mask) returns (string memory) {}
        catch {
            revert Reject(
                string.concat(
                    "tokenURI reverted (or needed > 2^24 gas): id ", vm.toString(id), " seed ", vm.toString(seed), " sealed ",
                    sealed_ ? "1" : "0", " key ", vm.toString(key), " mask ", vm.toString(mask)
                )
            );
        }
    }

    function checkEveryIdMaskState(uint256 idStep) public view {
        for (uint256 id = 1; id <= 512; id += idStep) {
            bytes32 seed = keccak256(abi.encode("acceptance seed", id));
            bytes32 key = keccak256(abi.encode("acceptance key", id));
            for (uint256 mask; mask < 16; ++mask) {
                this.checkNoRevert(id, seed, false, 0, mask);
                this.checkNoRevert(id, seed, true, key, mask);
            }
        }
    }

    /// Every value of every byte of the seed (and of the key), the rest pseudo-random.
    function checkByteSweep(uint256 valueStep) public view {
        for (uint256 pos; pos < 32; ++pos) {
            for (uint256 v; v < 256; v += valueStep) {
                bytes32 base = keccak256(abi.encode("sweep", pos, v));
                bytes32 x = (base & ~bytes32(uint256(0xff) << (8 * (31 - pos)))) | bytes32(v << (8 * (31 - pos)));
                this.checkNoRevert(1 + (pos * 256 + v) % 512, x, true, base, 0xF);
                this.checkNoRevert(1 + (pos * 256 + v) % 512, x, false, 0, 0);
                this.checkNoRevert(1 + (pos * 256 + v) % 512, base, true, x, (pos + v) % 16);
            }
        }
    }

    // --------------------------------------------------------------- 3. well-formed output

    /// Returns the decoded JSON and the gas tokenURI used.
    function checkWellFormed(uint256 id, bytes32 seed, bool sealed_, bytes32 key, uint256 mask)
        public
        returns (string memory json, uint256 gasUsed)
    {
        string memory uri;
        if (gasleft() < GAS_BUDGET + GAS_BUDGET / 32) revert Reject("harness itself ran low on gas: raise gas_limit");
        uint256 g = gasleft();
        try R.tokenURI{gas: GAS_BUDGET}(id, seed, sealed_, sealed_ ? key : bytes32(0), mask) returns (string memory u) {
            gasUsed = g - gasleft();
            uri = u;
        } catch {
            revert Reject("tokenURI reverted (or needed > 2^24 gas)");
        }
        if (gasUsed > worstGas) worstGas = gasUsed;
        json = string(_decodeDataUri(bytes(uri), "data:application/json;base64,"));

        // strict JSON: forge parses with serde_json, which rejects trailing commas, raw control
        // characters, unescaped quotes and trailing garbage.
        try vm.parseJson(json) returns (bytes memory) {}
        catch {
            revert Reject("metadata is not valid JSON");
        }
        string[] memory keys = vm.parseJsonKeys(json, ".");
        for (uint256 i; i < keys.length; ++i) {
            bytes32 k = keccak256(bytes(keys[i]));
            if (
                k != keccak256("name") && k != keccak256("description") && k != keccak256("image")
                    && k != keccak256("attributes")
            ) revert Reject(string.concat("unexpected top-level key: ", keys[i]));
        }
        if (!vm.keyExistsJson(json, ".name") || !vm.keyExistsJson(json, ".image")) revert Reject("missing name/image");
        if (!vm.keyExistsJson(json, ".description") || !vm.keyExistsJson(json, ".attributes")) {
            revert Reject("missing description/attributes");
        }
        string memory name = vm.parseJsonString(json, ".name");
        if (!vm.contains(name, string.concat("#", vm.toString(id)))) revert Reject("name does not carry the id");

        bytes memory svg = _decodeDataUri(bytes(vm.parseJsonString(json, ".image")), "data:image/svg+xml;base64,");
        _checkSvg(svg);
    }

    function _decodeDataUri(bytes memory uri, bytes memory prefix) internal pure returns (bytes memory) {
        if (uri.length < prefix.length || !_startsWith(uri, 0, prefix)) {
            revert Reject(string.concat("expected prefix ", string(prefix)));
        }
        bytes memory b64 = new bytes(uri.length - prefix.length);
        for (uint256 i; i < b64.length; ++i) {
            b64[i] = uri[prefix.length + i];
        }
        bytes memory out = _b64decode(b64);
        if (keccak256(bytes(vm.toBase64(out))) != keccak256(b64)) revert Reject("non-canonical base64");
        return out;
    }

    function _b64val(uint8 c) internal pure returns (uint256) {
        if (c >= 65 && c <= 90) return c - 65;
        if (c >= 97 && c <= 122) return c - 71;
        if (c >= 48 && c <= 57) return c + 4;
        if (c == 43) return 62;
        if (c == 47) return 63;
        revert Reject("invalid base64 character");
    }

    function _b64decode(bytes memory s) internal pure returns (bytes memory out) {
        uint256 n = s.length;
        if (n % 4 != 0) revert Reject("base64 length not a multiple of 4");
        if (n == 0) return out;
        uint256 pad = s[n - 1] == "=" ? (s[n - 2] == "=" ? 2 : 1) : 0;
        out = new bytes((n / 4) * 3 - pad);
        uint256 o;
        for (uint256 i; i < n; i += 4) {
            uint256 v;
            for (uint256 j; j < 4; ++j) {
                uint8 c = uint8(s[i + j]);
                uint256 d;
                if (c == 61) {
                    if (i + 4 != n || j < 4 - pad) revert Reject("misplaced base64 padding");
                } else {
                    d = _b64val(c);
                }
                v = (v << 6) | d;
            }
            if (o < out.length) out[o++] = bytes1(uint8(v >> 16));
            if (o < out.length) out[o++] = bytes1(uint8(v >> 8));
            if (o < out.length) out[o++] = bytes1(uint8(v));
        }
    }

    // --- minimal XML well-formedness checker for SVG

    function _checkSvg(bytes memory s) internal pure {
        uint256 n = s.length;
        if (!_startsWith(s, 0, "<svg")) revert Reject("SVG must start with <svg");
        string memory lower = vm.toLowercase(string(s));
        if (
            vm.contains(lower, "javascript:") || vm.contains(lower, "@import") || vm.contains(lower, "url(http")
                || vm.contains(lower, "url('http") || vm.contains(lower, 'url("http')
        ) revert Reject("SVG pulls remote content or script");
        bytes32[] memory stack = new bytes32[](64);
        uint256 depth;
        bool rootDone;
        uint256 i;
        while (i < n) {
            uint8 c = uint8(s[i]);
            if (c == 0x3c) {
                if (i + 1 >= n) revert Reject("SVG: dangling <");
                uint8 c1 = uint8(s[i + 1]);
                if (c1 == 0x2f) {
                    uint256 j = i + 2;
                    uint256 st = j;
                    while (j < n && _isNameChar(uint8(s[j]))) ++j;
                    if (j == st) revert Reject("SVG: empty closing tag");
                    bytes32 h = _hashRange(s, st, j);
                    while (j < n && _isWs(uint8(s[j]))) ++j;
                    if (j >= n || s[j] != ">") revert Reject("SVG: bad closing tag");
                    if (depth == 0 || stack[depth - 1] != h) revert Reject("SVG: mismatched closing tag");
                    --depth;
                    if (depth == 0) rootDone = true;
                    i = j + 1;
                } else if (_startsWith(s, i, "<!--")) {
                    i = _find(s, i + 4, "-->") + 3;
                } else if (_startsWith(s, i, "<![CDATA[")) {
                    if (depth == 0) revert Reject("SVG: CDATA outside root");
                    i = _find(s, i + 9, "]]>") + 3;
                } else if (c1 == 0x21 || c1 == 0x3f) {
                    revert Reject("SVG: DOCTYPE / processing instruction not allowed");
                } else {
                    if (rootDone) revert Reject("SVG: content after the root element");
                    (i, depth, rootDone) = _openTag(s, i, stack, depth);
                }
            } else if (c == 0x26) {
                _checkEntity(s, i);
                ++i;
            } else {
                if (depth == 0 && !_isWs(c)) revert Reject("SVG: text outside the root element");
                ++i;
            }
        }
        if (depth != 0 || !rootDone) revert Reject("SVG: unclosed element");
    }

    struct Tag {
        uint256 j;
        uint256 ns;
        bool isRoot;
        bool sawNs;
        bool selfClose;
        bytes32[] seen;
    }

    function _openTag(bytes memory s, uint256 i, bytes32[] memory stack, uint256 depth)
        internal
        pure
        returns (uint256, uint256, bool rootDone)
    {
        Tag memory t;
        t.j = i + 1;
        uint256 st = t.j;
        if (!_isNameStart(uint8(s[t.j]))) revert Reject("SVG: bad tag name");
        while (t.j < s.length && _isNameChar(uint8(s[t.j]))) ++t.j;
        bytes32 h = _hashRange(s, st, t.j);
        bytes32 lh = keccak256(bytes(vm.toLowercase(string(_slice(s, st, t.j)))));
        if (
            lh == keccak256("script") || lh == keccak256("foreignobject") || lh == keccak256("iframe")
                || lh == keccak256("embed") || lh == keccak256("object")
        ) revert Reject(string.concat("SVG: banned element <", string(_slice(s, st, t.j)), ">"));
        t.isRoot = depth == 0;
        if (t.isRoot && h != keccak256("svg")) revert Reject("SVG: root must be <svg>");
        t.seen = new bytes32[](32);
        while (_attribute(s, t)) {}
        if (t.isRoot && !t.sawNs) revert Reject("SVG: root lacks xmlns");
        if (!t.selfClose) {
            if (depth == 64) revert Reject("SVG: nesting too deep");
            stack[depth++] = h;
        } else if (t.isRoot) {
            rootDone = true;
        }
        return (t.j, depth, rootDone);
    }

    /// Parses one attribute (or the end of the tag). Returns false at the end of the tag.
    function _attribute(bytes memory s, Tag memory t) internal pure returns (bool) {
        uint256 n = s.length;
        uint256 ws = t.j;
        while (t.j < n && _isWs(uint8(s[t.j]))) ++t.j;
        if (t.j >= n) revert Reject("SVG: unterminated tag");
        if (s[t.j] == "/") {
            if (t.j + 1 >= n || s[t.j + 1] != ">") revert Reject("SVG: bad self-closing tag");
            t.selfClose = true;
            t.j += 2;
            return false;
        }
        if (s[t.j] == ">") {
            ++t.j;
            return false;
        }
        if (t.j == ws) revert Reject("SVG: missing space before attribute");
        uint256 an = t.j;
        if (!_isNameStart(uint8(s[t.j]))) revert Reject("SVG: bad attribute name");
        while (t.j < n && _isNameChar(uint8(s[t.j]))) ++t.j;
        bytes32 ah = _hashRange(s, an, t.j);
        for (uint256 k; k < t.ns; ++k) {
            if (t.seen[k] == ah) revert Reject("SVG: duplicate attribute");
        }
        if (t.ns == 32) revert Reject("SVG: too many attributes");
        t.seen[t.ns++] = ah;
        if (t.j - an >= 2 && (uint8(s[an]) | 0x20) == 0x6f && (uint8(s[an + 1]) | 0x20) == 0x6e) {
            revert Reject("SVG: event handler attribute");
        }
        while (t.j < n && _isWs(uint8(s[t.j]))) ++t.j;
        if (t.j >= n || s[t.j] != "=") revert Reject("SVG: attribute without value");
        ++t.j;
        while (t.j < n && _isWs(uint8(s[t.j]))) ++t.j;
        if (t.j >= n || (s[t.j] != '"' && s[t.j] != "'")) revert Reject("SVG: unquoted attribute value");
        bytes1 q = s[t.j];
        ++t.j;
        uint256 vs = t.j;
        while (t.j < n && s[t.j] != q) {
            if (s[t.j] == "<") revert Reject("SVG: < inside attribute value");
            if (s[t.j] == "&") _checkEntity(s, t.j);
            ++t.j;
        }
        if (t.j >= n) revert Reject("SVG: unterminated attribute value");
        if (t.isRoot && ah == keccak256("xmlns")) {
            if (_hashRange(s, vs, t.j) != keccak256("http://www.w3.org/2000/svg")) revert Reject("SVG: wrong xmlns");
            t.sawNs = true;
        }
        if (ah == keccak256("href") || ah == keccak256("xlink:href")) {
            if (!(t.j > vs && (s[vs] == "#" || _startsWith(s, vs, "data:image/")))) {
                revert Reject("SVG: external reference (href must be #id or data:image)");
            }
        }
        ++t.j;
        return true;
    }

    function _checkEntity(bytes memory s, uint256 i) internal pure {
        if (_startsWith(s, i, "&amp;") || _startsWith(s, i, "&lt;") || _startsWith(s, i, "&gt;")) return;
        if (_startsWith(s, i, "&quot;") || _startsWith(s, i, "&apos;")) return;
        if (_startsWith(s, i, "&#")) {
            uint256 j = i + 2;
            bool hex_ = j < s.length && (s[j] == "x");
            if (hex_) ++j;
            uint256 st = j;
            while (j < s.length && (_isDigit(uint8(s[j])) || (hex_ && _isHexLetter(uint8(s[j]))))) ++j;
            if (j > st && j < s.length && s[j] == ";") return;
        }
        revert Reject("SVG: bare & (not an entity)");
    }

    function _find(bytes memory s, uint256 from, bytes memory pat) internal pure returns (uint256) {
        for (uint256 i = from; i + pat.length <= s.length; ++i) {
            if (_startsWith(s, i, pat)) return i;
        }
        revert Reject("SVG: unterminated comment/CDATA");
    }

    // --------------------------------------------------------------- 5. purity (state diff)

    function checkPure(uint256 id, bytes32 seed, bool sealed_, bytes32 key, uint256 mask) public {
        vm.startStateDiffRecording();
        R.tokenURI(id, seed, sealed_, sealed_ ? key : bytes32(0), mask);
        VmSafe.AccountAccess[] memory a = vm.stopAndReturnStateDiff();
        for (uint256 i; i < a.length; ++i) {
            if (a[i].storageAccesses.length != 0) {
                revert Reject(
                    string.concat("storage slot touched in ", vm.toString(a[i].account), " (mutable pointer / state)")
                );
            }
            VmSafe.AccountAccessKind k = a[i].kind;
            address acct = a[i].account;
            if (
                k == VmSafe.AccountAccessKind.Call || k == VmSafe.AccountAccessKind.StaticCall
                    || k == VmSafe.AccountAccessKind.DelegateCall || k == VmSafe.AccountAccessKind.CallCode
            ) {
                if (acct == address(R) && a[i].accessor == address(this)) continue; // the call under test
                if (_isPrecompile(acct) || _listed(S.codeContracts, acct)) continue;
                revert Reject(string.concat("renderer called ", vm.toString(acct)));
            } else if (
                k == VmSafe.AccountAccessKind.Extcodecopy || k == VmSafe.AccountAccessKind.Extcodesize
                    || k == VmSafe.AccountAccessKind.Extcodehash
            ) {
                if (!_listed(S.dataContracts, acct) && !_listed(S.codeContracts, acct) && acct != address(R)) {
                    revert Reject(string.concat("renderer read code of undeclared ", vm.toString(acct)));
                }
            } else if (k != VmSafe.AccountAccessKind.Resume) {
                revert Reject("renderer touched balances / created / selfdestructed");
            }
        }
    }

    function _isPrecompile(address a) internal pure returns (bool) {
        uint160 x = uint160(a);
        return (x >= 1 && x <= 0x11) || x == 0x100;
    }

    function _listed(address[] storage l, address a) internal view returns (bool) {
        for (uint256 i; i < l.length; ++i) {
            if (l[i] == a) return true;
        }
        return false;
    }

    // --------------------------------------------------------------- 6. determinism

    function checkDeterministic(uint256 id, bytes32 seed, bool sealed_, bytes32 key, uint256 mask) public {
        bytes32 k0 = sealed_ ? key : bytes32(0);
        bytes32 h0 = keccak256(bytes(R.tokenURI(id, seed, sealed_, k0, mask)));
        uint256 chain = block.chainid;
        vm.warp(vm.getBlockTimestamp() + 987_654);
        vm.roll(vm.getBlockNumber() + 4321);
        vm.prevrandao(keccak256("other randomness"));
        vm.fee(77 gwei);
        vm.chainId(chain == 1 ? 10 : 1);
        vm.coinbase(address(0xC0FFEE));
        vm.txGasPrice(123 gwei);
        vm.prank(address(0xBEEF), address(0xF00D));
        bytes32 h1 = keccak256(bytes(R.tokenURI{gas: GAS_BUDGET}(id, seed, sealed_, k0, mask)));
        bytes32 h2 = keccak256(bytes(R.tokenURI{gas: GAS_BUDGET + 3_000_001}(id, seed, sealed_, k0, mask)));
        vm.chainId(chain);
        if (h0 != h1 || h0 != h2) revert Reject("output depends on block / tx context or gas");
    }

    // --------------------------------------------------------------- 7. stable traits

    function _traits(string memory json) internal view returns (string[] memory types, bytes32[] memory vals) {
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".attributes[", vm.toString(n), "]"))) ++n;
        types = new string[](n);
        vals = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            string memory p = string.concat(".attributes[", vm.toString(i), "]");
            if (!vm.keyExistsJson(json, string.concat(p, ".trait_type")) || !vm.keyExistsJson(json, string.concat(p, ".value"))) {
                revert Reject("attribute without trait_type/value");
            }
            types[i] = vm.parseJsonString(json, string.concat(p, ".trait_type"));
            vals[i] = keccak256(vm.parseJson(json, string.concat(p, ".value")));
        }
    }

    function _isStateTrait(string memory t) internal view returns (bool) {
        for (uint256 i; i < S.stateTraits.length; ++i) {
            if (keccak256(bytes(S.stateTraits[i])) == keccak256(bytes(t))) return true;
        }
        return false;
    }

    /// For one seed: every state gives the declared trait list, and non-state traits never move.
    function checkStableTraits(uint256 id, bytes32 seed) public {
        (string memory base,) = this.checkWellFormed(id, seed, false, 0, 0);
        (string[] memory t0, bytes32[] memory v0) = _traits(base);
        _sameNames(t0);
        for (uint256 s; s < 2; ++s) {
            for (uint256 mask; mask < 16; ++mask) {
                for (uint256 kk; kk < (s == 1 ? 3 : 1); ++kk) {
                    bytes32 key = kk == 0 ? keccak256(abi.encode(seed, "k")) : kk == 1 ? bytes32(0) : ~bytes32(0);
                    (string memory j,) = this.checkWellFormed(id, seed, s == 1, key, mask);
                    (string[] memory t, bytes32[] memory v) = _traits(j);
                    _sameNames(t);
                    for (uint256 i; i < t.length; ++i) {
                        if (!_isStateTrait(t[i]) && v[i] != v0[i]) {
                            revert Reject(string.concat("trait '", t[i], "' changes with sealed/key/mask"));
                        }
                    }
                }
            }
        }
    }

    function _sameNames(string[] memory t) internal view {
        if (t.length != S.traitTypes.length) {
            revert Reject(string.concat("attribute count ", vm.toString(t.length), " != ", vm.toString(S.traitTypes.length)));
        }
        for (uint256 i; i < t.length; ++i) {
            if (keccak256(bytes(t[i])) != keccak256(bytes(S.traitTypes[i]))) {
                revert Reject(string.concat("trait_type '", t[i], "' at index ", vm.toString(i), " is not '", S.traitTypes[i], "'"));
            }
        }
    }

    // --------------------------------------------------------------- 8. through QuantumBoys

    function checkThroughBoys() public {
        QuantumBoys qb = new QuantumBoys(factory, address(canary), R, treasury, mintStart);
        Seal seal = _aliceSeal();
        if (vm.getBlockTimestamp() < mintStart) vm.warp(mintStart);
        vm.prank(alice);
        qb.mint{value: 0.015 ether}(alice, 1); // id 1: dormant, in an EOA
        vm.prank(alice);
        qb.mint{value: 0.015 ether}(address(seal), 1); // id 2: sealed
        for (uint256 rung = 1; rung <= 4; ++rung) {
            _breakRung(rung);
        }
        for (uint256 id = 1; id <= 2; ++id) {
            bool inSeal = id == 2;
            uint256 g = gasleft();
            string memory got;
            try qb.tokenURI(id) returns (string memory u) {
                got = u;
            } catch {
                revert Reject("QuantumBoys.tokenURI reverted");
            }
            uint256 used = g - gasleft();
            if (used > GAS_BUDGET) revert Reject(string.concat("QuantumBoys.tokenURI gas ", vm.toString(used), " > 2^24"));
            string memory want = R.tokenURI(id, qb.seedOf(id), inSeal, inSeal ? seal.keyHash() : bytes32(0), 0xF);
            if (keccak256(bytes(got)) != keccak256(bytes(want))) revert Reject("QuantumBoys output != renderer output");
            emit log_named_uint(inSeal ? "QuantumBoys.tokenURI gas, sealed, 4 rungs fallen" : "QuantumBoys.tokenURI gas, dormant, 4 rungs fallen", used);
        }
    }

    // --------------------------------------------------------------- helpers

    function _startsWith(bytes memory s, uint256 pos, bytes memory p) internal pure returns (bool) {
        if (pos + p.length > s.length) return false;
        for (uint256 i; i < p.length; ++i) {
            if (s[pos + i] != p[i]) return false;
        }
        return true;
    }

    function _slice(bytes memory s, uint256 a, uint256 b) internal pure returns (bytes memory o) {
        o = new bytes(b - a);
        for (uint256 i; i < o.length; ++i) {
            o[i] = s[a + i];
        }
    }

    function _hashRange(bytes memory s, uint256 a, uint256 b) internal pure returns (bytes32 h) {
        assembly {
            h := keccak256(add(add(s, 0x20), a), sub(b, a))
        }
    }

    function _isWs(uint8 c) internal pure returns (bool) {
        return c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d;
    }

    function _isDigit(uint8 c) internal pure returns (bool) {
        return c >= 0x30 && c <= 0x39;
    }

    function _isHexLetter(uint8 c) internal pure returns (bool) {
        return (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
    }

    function _isNameStart(uint8 c) internal pure returns (bool) {
        return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c == 0x5f || c == 0x3a;
    }

    function _isNameChar(uint8 c) internal pure returns (bool) {
        return _isNameStart(c) || _isDigit(c) || c == 0x2d || c == 0x2e;
    }
}

/// The tests every renderer must pass. Concrete suites only provide `_deployRenderer()`.
abstract contract RendererAcceptance is RendererAcceptanceBase {
    function _deployRenderer() internal virtual returns (IQuantumBoysRenderer, Spec memory);

    /// Step through ids in the exhaustive no-revert test (1 = all 512).
    function _idStep() internal pure virtual returns (uint256) {
        return 1;
    }

    /// Step through byte values in the sweep (1 = all 256).
    function _valueStep() internal pure virtual returns (uint256) {
        return 1;
    }

    function setUp() public virtual override {
        super.setUp();
        Spec memory s;
        (R, s) = _deployRenderer();
        S = s;
    }

    function test_1_codeSizeNoCallOpcodesImmutableData() public {
        checkCode();
        emit log_named_uint("renderer runtime bytes (EIP-170 max 24576)", address(R).code.length);
    }

    function test_2_noRevert_everyId_everyMask_bothStates() public view {
        checkEveryIdMaskState(_idStep());
    }

    function test_3_noRevert_everySeedAndKeyByteValue() public view {
        checkByteSweep(_valueStep());
    }

    /// forge-config: default.fuzz.runs = 256
    function testFuzz_4_wellFormed(uint256 id, bytes32 seed, bool sealed_, bytes32 key, uint8 mask) public {
        checkWellFormed(bound(id, 1, 512), seed, sealed_, key, mask % 16);
    }

    function test_5_wellFormed_gasBudget_worstStates() public {
        for (uint256 j; j < 8; ++j) {
            bytes32 seed = keccak256(abi.encode("gas seed", j));
            this.checkWellFormed(512, seed, true, ~bytes32(0), 0xF);
            this.checkWellFormed(1, seed, false, 0, 0);
        }
        this.checkWellFormed(512, ~bytes32(0), true, ~bytes32(0), 0xF);
        this.checkWellFormed(512, bytes32(0), true, bytes32(0), 0xF);
        emit log_named_uint("worst renderer.tokenURI gas seen", worstGas);
        assertLe(worstGas, GAS_BUDGET, "tokenURI over the 2^24 gas budget");
    }

    function test_6_pure_noStorage_noCalls() public {
        for (uint256 j; j < 4; ++j) {
            bytes32 seed = keccak256(abi.encode("pure", j));
            for (uint256 mask; mask < 16; mask += 5) {
                this.checkPure(1 + j * 100, seed, true, keccak256(abi.encode(seed)), mask);
                this.checkPure(1 + j * 100, seed, false, 0, mask);
            }
        }
    }

    function test_7_deterministic() public {
        checkDeterministic(7, keccak256("det"), true, keccak256("key"), 0x5);
        checkDeterministic(500, keccak256("det2"), false, 0, 0);
    }

    function test_8_stableTraitNamesAndCount() public {
        for (uint256 j; j < 3; ++j) {
            checkStableTraits(1 + j * 255, keccak256(abi.encode("traits", j)));
        }
    }

    function test_9_throughQuantumBoys() public {
        checkThroughBoys();
    }
}

// =================================================================================================
//  Concrete suites
// =================================================================================================

/// The placeholder in src/ (what the current tests cover).
contract PlaceholderRendererAcceptance is RendererAcceptance {
    function _deployRenderer() internal override returns (IQuantumBoysRenderer r, Spec memory s) {
        r = new QuantumBoysRenderer();
        s.traitTypes = new string[](7);
        (s.traitTypes[0], s.traitTypes[1], s.traitTypes[2], s.traitTypes[3]) = ("State", "Head", "Eyes", "Mouth");
        (s.traitTypes[4], s.traitTypes[5], s.traitTypes[6]) = ("Hue", "Orbit", "Canary Rungs Fallen");
        s.stateTraits = new string[](2);
        (s.stateTraits[0], s.stateTraits[1]) = ("State", "Canary Rungs Fallen");
    }
}

/// A layered 32x32 pixel renderer reading immutable SSTORE2 data: the likely shape of the final
/// art, written the way it has to be written to pass (one buffer, run-length rects).
contract BufferedPixelRendererAcceptance is RendererAcceptance {
    function _deployRenderer() internal override returns (IQuantumBoysRenderer r, Spec memory s) {
        address d = SSTORE2Lite.write(FakeArt.maps());
        address p = SSTORE2Lite.write(FakeArt.palette());
        r = new BufferedPixelRenderer(d, p);
        s.traitTypes = new string[](6);
        (s.traitTypes[0], s.traitTypes[1], s.traitTypes[2]) = ("State", "Body", "Head");
        (s.traitTypes[3], s.traitTypes[4], s.traitTypes[5]) = ("Eyes", "Background", "Canary Rungs Fallen");
        s.stateTraits = new string[](2);
        (s.stateTraits[0], s.stateTraits[1]) = ("State", "Canary Rungs Fallen");
        s.dataContracts = new address[](2);
        (s.dataContracts[0], s.dataContracts[1]) = (d, p);
    }

    function _idStep() internal pure override returns (uint256) {
        return 37;
    }

    function _valueStep() internal pure override returns (uint256) {
        return 51;
    }
}
