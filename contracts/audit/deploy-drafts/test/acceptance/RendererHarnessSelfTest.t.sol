// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {RendererAcceptanceBase} from "./RendererAcceptance.t.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {QuantumBoysRenderer} from "../../src/QuantumBoysRenderer.sol";
import {IQuantumBoysRenderer} from "../../src/interfaces/IQuantumBoysRenderer.sol";
import {
    SSTORE2Lite,
    FakeArt,
    BufferedPixelRenderer,
    NaivePixelRenderer,
    MutablePointerRenderer,
    ExternalCallRenderer,
    QuirkyRenderer
} from "./fixtures/RendererFixtures.sol";

/// Proves each acceptance check rejects the defect it exists for. Every test PASSES when the
/// harness correctly REJECTS a bad renderer. Also shows, end to end, why two of the defects
/// matter for holders (art changed by an ECDSA key; art unreadable).
contract RendererHarnessSelfTest is RendererAcceptanceBase {
    function _expectReject(bytes memory call, string memory why) internal {
        (bool ok, bytes memory err) = address(this).call(call);
        assertFalse(ok, string.concat("harness accepted a bad renderer: ", why));
        assertEq(bytes4(err), Reject.selector, "failed for another reason than a harness rejection");
        bytes memory reason = new bytes(err.length - 4);
        for (uint256 i; i < reason.length; ++i) {
            reason[i] = err[i + 4];
        }
        emit log_named_string(why, abi.decode(reason, (string)));
    }

    function _plainSpec() internal {
        delete S;
        S.traitTypes.push("State");
        S.traitTypes.push("Eyes");
        S.traitTypes.push("Canary Rungs Fallen");
        S.stateTraits.push("State");
        S.stateTraits.push("Canary Rungs Fallen");
    }

    function _quirky(uint256 q) internal {
        R = new QuirkyRenderer(q);
        _plainSpec();
    }

    // --- control: the clean quirky renderer passes everything the others fail

    function test_control_cleanFixturePasses() public {
        _quirky(0);
        checkCode();
        checkEveryIdMaskState(31);
        checkByteSweep(5);
        checkWellFormed(3, keccak256("x"), true, keccak256("k"), 0xF);
        checkPure(3, keccak256("x"), true, keccak256("k"), 0xF);
        checkDeterministic(3, keccak256("x"), true, keccak256("k"), 0xF);
        checkStableTraits(3, keccak256("x"));
        checkThroughBoys();
    }

    // --- 1. code

    function test_rejects_externalCallRenderer_staticScan() public {
        R = new ExternalCallRenderer(new QuantumBoysRenderer());
        _plainSpec();
        _expectReject(abi.encodeCall(this.checkCode, ()), "external call (static)");
    }

    function test_rejects_oversizeRenderer() public {
        address big = makeAddr("big renderer");
        vm.etch(big, new bytes(24_577));
        R = IQuantumBoysRenderer(big);
        _plainSpec();
        _expectReject(abi.encodeCall(this.checkCode, ()), "over EIP-170");
    }

    function test_rejects_rendererThatIs7702DelegatedEoa() public {
        address eoa = makeAddr("deployer EOA used as renderer");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(new QuantumBoysRenderer())));
        R = IQuantumBoysRenderer(eoa);
        _plainSpec();
        _expectReject(abi.encodeCall(this.checkCode, ()), "7702 renderer");
    }

    function test_rejects_dataPointerThatIs7702DelegatedEoa() public {
        address d = SSTORE2Lite.write(FakeArt.maps());
        address p = SSTORE2Lite.write(FakeArt.palette());
        R = new BufferedPixelRenderer(d, p);
        _plainSpec();
        // the "palette" pointer is an EOA whose code its key can swap at will
        address eoa = makeAddr("palette EOA");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", p));
        S.dataContracts.push(d);
        S.dataContracts.push(eoa);
        _expectReject(abi.encodeCall(this.checkCode, ()), "7702 data pointer");
    }

    // --- 2. no revert

    function test_rejects_revertWhenSealedAndAllRungsFell() public {
        _quirky(2);
        _expectReject(abi.encodeCall(this.checkEveryIdMaskState, (31)), "revert on a reachable state");
    }

    function test_rejects_revertOnOneSeedByteValue_sweepFindsIt() public {
        _quirky(9);
        // A random seed hits this 1 time in 256; the byte sweep hits it every time.
        _expectReject(abi.encodeCall(this.checkByteSweep, (1)), "seed byte out of range");
    }

    // --- 3. well-formed

    function test_rejects_invalidJson() public {
        _quirky(3);
        _expectReject(abi.encodeCall(this.checkWellFormed, (1, keccak256("s"), false, 0, 0)), "bad JSON");
    }

    function test_rejects_unclosedSvgElement() public {
        _quirky(4);
        _expectReject(abi.encodeCall(this.checkWellFormed, (1, keccak256("s"), false, 0, 0)), "bad SVG");
    }

    function test_rejects_scriptInSvg() public {
        _quirky(7);
        _expectReject(abi.encodeCall(this.checkWellFormed, (1, keccak256("s"), false, 0, 0)), "script");
    }

    function test_rejects_remoteImage() public {
        _quirky(8);
        _expectReject(abi.encodeCall(this.checkWellFormed, (1, keccak256("s"), false, 0, 0)), "remote image");
    }

    // --- 4. gas: the naive pixel renderer (string.concat in a loop) is unreadable

    function test_rejects_naivePixelRenderer_gas() public {
        address d = SSTORE2Lite.write(FakeArt.maps());
        address p = SSTORE2Lite.write(FakeArt.palette());
        IQuantumBoysRenderer naive = new NaivePixelRenderer(d, p);
        IQuantumBoysRenderer buffered = new BufferedPixelRenderer(d, p);
        bytes32 seed = keccak256("gas");

        uint256 g = gasleft();
        buffered.tokenURI(1, seed, true, keccak256("k"), 0xF);
        uint256 good = g - gasleft();

        g = gasleft();
        (bool ok,) = address(naive).staticcall{gas: 200_000_000}(
            abi.encodeCall(IQuantumBoysRenderer.tokenURI, (1, seed, true, keccak256("k"), 0xF))
        );
        uint256 bad = g - gasleft();
        emit log_named_uint("buffered pixel renderer, tokenURI gas", good);
        emit log_named_uint("naive pixel renderer, tokenURI gas (or gas burnt before OOG)", bad);
        emit log_named_string("naive call completed within 200M gas", ok ? "yes" : "no");
        assertLe(good, GAS_BUDGET);
        assertGt(bad, GAS_BUDGET, "naive renderer is over the 2^24 budget");
        assertGt(bad, 50_000_000, "and over geth's default 50M eth_call cap");

        // Wired into QuantumBoys, every tokenURI call under a 50M eth_call cap reverts: the art
        // can never be read, and the renderer can never be replaced.
        QuantumBoys qb = new QuantumBoys(factory, address(canary), naive, treasury, mintStart);
        vm.warp(mintStart);
        vm.prank(alice);
        qb.mint{value: 0.015 ether}(alice, 1);
        (ok,) = address(qb).staticcall{gas: 50_000_000}(abi.encodeCall(qb.tokenURI, (1)));
        assertFalse(ok, "QuantumBoys.tokenURI fails under a 50M eth_call cap");
    }

    // --- 5. purity: the owner-settable pointer ("upload art, lock later")

    function test_rejects_mutablePointerRenderer_andShowsArtSwap() public {
        MutablePointerRenderer m = new MutablePointerRenderer(new QuantumBoysRenderer());
        R = m;
        _plainSpec();
        _expectReject(abi.encodeCall(this.checkPure, (1, keccak256("s"), true, keccak256("k"), 0)), "mutable pointer");

        // Why it matters: QuantumBoys says "nobody can change the art later" and has no owner,
        // but the renderer's owner (an ECDSA EOA, here this test contract) swaps every Boy's art,
        // sealed Boys included, with no post-quantum signature.
        QuantumBoys qb = new QuantumBoys(factory, address(canary), m, treasury, mintStart);
        vm.warp(mintStart);
        vm.prank(alice);
        qb.mint{value: 0.015 ether}(address(_aliceSeal()), 1);
        string memory before = qb.tokenURI(1);
        m.setArt(new QuirkyRenderer(7)); // e.g. an SVG with a <script>, or a blank / offensive image
        string memory afterSwap = qb.tokenURI(1);
        assertTrue(qb.isSealed(1));
        assertTrue(keccak256(bytes(before)) != keccak256(bytes(afterSwap)), "sealed Boy's art changed by an ECDSA key");
    }

    function test_rejects_externalCallRenderer_dynamic() public {
        R = new ExternalCallRenderer(new QuantumBoysRenderer());
        _plainSpec();
        _expectReject(abi.encodeCall(this.checkPure, (1, keccak256("s"), true, keccak256("k"), 0)), "external call (dynamic)");
    }

    // --- 6. determinism

    function test_rejects_clockRenderer() public {
        _quirky(1);
        _expectReject(abi.encodeCall(this.checkDeterministic, (1, keccak256("s"), true, keccak256("k"), 0)), "reads the clock");
    }

    // --- 7. stable traits

    function test_rejects_attributeCountDrift() public {
        _quirky(5);
        _expectReject(abi.encodeCall(this.checkStableTraits, (1, keccak256("s"))), "attribute count changes when sealed");
    }

    function test_rejects_rarityTraitTakenFromSealKey() public {
        _quirky(6);
        _expectReject(abi.encodeCall(this.checkStableTraits, (1, keccak256("s"))), "trait chosen by the Seal key");
    }
}
