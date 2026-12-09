// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test, console} from "forge-std/Test.sol";
import {DeployQuantumBoys, DryRunFalcon} from "../script/DeployQuantumBoys.s.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {FalconVerifier} from "../src/verifiers/FalconVerifier.sol";
import {SlhDsaVerifier} from "../src/verifiers/SlhDsaVerifier.sol";
import {ArtData} from "../script/ArtData.sol";
import {SlowCall} from "./mocks/SlowCall.sol";

/// The deploy script, run the way forge runs it, minus the network.
///
/// The treasury's two signatures are made off-chain by its real keys, which these tests don't
/// have, so each verifier is told to accept exactly the bytes given, on exactly the planned
/// message (the real SLH-DSA check of a treasury signature is rehearsed on a local chain with an
/// OpenSSL key; see the README). Everything else is real: the real verifiers (or, in a dry run, the
/// stand-in for Falcon), NIST's Falcon vectors, and every check the script makes.
contract DeployTest is Test {
    DeployQuantumBoys s;
    address deployer = makeAddr("deployer");
    string falconVectors;
    string constant STAND_IN_ART = "test/data/art-standin/art.bin";
    string constant BIG_ART = "test/data/art-big/art.bin"; // the stand-in plus a heavy layer: 3 data contracts

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.roll(100);
        s = new DeployQuantumBoys();
        falconVectors = vm.readFile("test/data/falcon512-kat.json");
    }

    // ------------------------------------------------------------------ helpers

    function _inputs(bool dryRun) internal view returns (DeployQuantumBoys.Inputs memory a) {
        a.dryRun = dryRun;
        a.chainId = block.chainid;
        a.deployer = deployer;
        a.planNonce = vm.getNonce(deployer);
        a.mintStart = vm.getBlockTimestamp() + 1 days;
        a.mintEnd = a.mintStart + 7 days;
        a.allowlistRoot = keccak256("test allowlist root");
        a.allowPlaceholderArt = true;
        a.gasMultiplierPct = 130;
        a.falconPk = dryRun ? bytes("dry-run treasury falcon key") : s.falconKeyToCompact(_nistPk(1));
        a.slhPk = abi.encodePacked(keccak256("treasury slh-dsa public key"));
        a.falconSig = bytes.concat(new bytes(1063), hex"01");
        a.slhSig = bytes.concat(new bytes(7855), hex"02");
        a.artistFalconPk = dryRun ? bytes("dry-run artist falcon key") : s.falconKeyToCompact(_nistPk(2));
        a.artistSlhPk = abi.encodePacked(keccak256("artist slh-dsa public key"));
        a.art = vm.readFileBinary(STAND_IN_ART);
    }

    /// The treasury signs: each verifier accepts exactly these bytes on exactly the planned message.
    function _treasurySigns(DeployQuantumBoys.Inputs memory a) internal returns (DeployQuantumBoys.Plan memory p) {
        p = s.planFor(a);
        if (!a.dryRun) _accept(p.falcon, a.falconPk, p.message, a.falconSig);
        _accept(p.slh, a.slhPk, p.message, a.slhSig);
    }

    function _accept(address verifier, bytes memory pk, bytes memory message, bytes memory sig) internal {
        bool empty = verifier.code.length == 0;
        vm.mockCall(verifier, abi.encodeCall(IPQVerifier.verify, (pk, message, sig)), abi.encode(true));
        if (empty) vm.etch(verifier, ""); // mockCall leaves a byte of code; the deploy must find the address empty
        assertEq(verifier.code.length == 0, empty);
    }

    function _launch(bool dryRun) internal returns (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) {
        a = _inputs(dryRun);
        _treasurySigns(a);
        d = s.deploy(a);
    }

    function _nistPk(uint256 i) internal view returns (bytes memory) {
        return vm.parseJsonBytes(falconVectors, string.concat(".v[", vm.toString(i), "].pk"));
    }

    /// NIST vector i as a standard detached signature: header 0x39, nonce, compressed s2.
    function _nistDetached(uint256 i) internal view returns (bytes memory sig, bytes memory message) {
        string memory p = string.concat(".v[", vm.toString(i), "]");
        bytes memory sm = vm.parseJsonBytes(falconVectors, string.concat(p, ".sm"));
        uint256 mlen = vm.parseJsonUint(falconVectors, string.concat(p, ".mlen"));
        message = vm.parseJsonBytes(falconVectors, string.concat(p, ".msg"));
        // sm = length (2) | nonce (40) | message | 0x29 | compressed s2
        bytes memory nonce = new bytes(40);
        for (uint256 k; k < 40; ++k) {
            nonce[k] = sm[2 + k];
        }
        uint256 s2At = 2 + 40 + mlen + 1;
        bytes memory s2 = new bytes(sm.length - s2At);
        for (uint256 k; k < s2.length; ++k) {
            s2[k] = sm[s2At + k];
        }
        sig = abi.encodePacked(hex"39", nonce, s2);
    }

    function _check(DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a, bytes memory why) internal {
        DeployQuantumBoys v = new DeployQuantumBoys();
        DeployQuantumBoys.Deployment memory live = v.deploymentOf(d.boys);
        if (why.length != 0) vm.expectRevert(why);
        v.check(live, a, true);
    }

    /// check() on the deployment as given (not as read back from QuantumBoys); then the fakes go.
    function _checkWith(DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a, bytes memory why)
        internal
    {
        DeployQuantumBoys v = new DeployQuantumBoys();
        vm.expectRevert(why);
        v.check(d, a, true);
        vm.clearMockedCalls();
    }

    // ------------------------------------------------------------------ it launches

    function test_dryRun_launchesAsPlanned() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        DeployQuantumBoys.Deployment memory d = s.deploy(a);

        assertEq(d.falcon, p.falcon);
        assertEq(d.slh, p.slh);
        assertEq(address(d.registry), p.registry);
        assertEq(address(d.factory), p.factory);
        assertEq(d.factory.implementation(), p.implementation);
        assertEq(address(d.treasury), p.treasury);
        assertEq(d.factory.createDigest(p.main, p.backup, s.TREASURY_ORDER_DELAY()), p.digest);
        assertEq(d.treasury.orderDelay(), 7 days, "the treasury waits a week");
        assertEq(d.boys.treasury(), p.treasury);
        // the fee: half to the treasury, half to the artist's Seal, which follows from the artist's keys
        assertEq(address(d.splitter), address(d.boys.royaltySplitter()));
        assertEq(d.splitter.treasury(), p.treasury);
        assertEq(d.splitter.artist(), p.artist);
        assertEq(
            p.artist,
            d.factory.sealAddress(
                Seal.Key(d.falcon, keccak256(a.artistFalconPk)), Seal.Key(d.slh, keccak256(a.artistSlhPk))
            )
        );
        assertEq(p.artist.code.length, 0, "the artist makes their Seal later");
        assertTrue(d.registry.isTrustedFor(d.falcon, 1) && d.registry.isTrustedFor(d.slh, 2));
        assertEq(d.registry.bountyOf(d.falcon) + d.registry.bountyOf(d.slh), 0, "bounties launch empty");
        assertEq(vm.getNonce(deployer), 7 + ArtData.count(a.art.length, ArtData.CHUNK), "one transaction per step");
        assertEq(d.renderer.artHash(), keccak256(a.art));
    }

    function test_real_launchesOnTheRealVerifiers() public {
        (DeployQuantumBoys.Deployment memory d,) = _launch(false);
        assertEq(d.falcon.codehash, keccak256(type(FalconVerifier).runtimeCode));
        assertEq(d.slh.codehash, keccak256(type(SlhDsaVerifier).runtimeCode));
        (address mv,) = d.treasury.main();
        assertEq(mv, d.falcon);
    }

    function test_verifyDeployment_passesOnACleanLaunch() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(false);
        _check(d, a, "");
    }

    // ------------------------------------------------------------------ refuses before sending

    function test_refuses_wrongChain() public {
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.chainId = 1;
        vm.expectRevert(bytes("wrong chain: the RPC is not on EXPECTED_CHAIN_ID"));
        s.deploy(a);
    }

    function test_refuses_dryRunOffTheLocalChain() public {
        vm.chainId(11155111);
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        vm.expectRevert(bytes("DRY_RUN uses a fake Falcon verifier: local chain (31337) only"));
        s.deploy(a);
    }

    function test_refuses_standInArtOnMainnet_evenWhenAllowed() public {
        vm.chainId(1);
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.allowPlaceholderArt = true;
        vm.expectRevert(
            bytes("the art is still the stand-in, and it can never be changed after deploy: put the final art in first")
        );
        s.deploy(a);
    }

    /// Mainnet: the allowlist must be set (a zero root would close the first two hours to all).
    function test_refuses_noAllowlistOnMainnet() public {
        vm.chainId(1);
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.allowlistRoot = 0;
        vm.expectRevert(bytes("ALLOWLIST_ROOT is missing: on mainnet the allowlist must be set (node script/allowlist.mjs)"));
        s.deploy(a);
    }

    function test_refuses_standInArtOnATestNetwork_unlessAllowed() public {
        vm.chainId(11155111);
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.allowPlaceholderArt = false;
        vm.expectRevert(bytes("the art is still the stand-in: set ALLOW_PLACEHOLDER_ART=true for a test-network rehearsal"));
        s.deploy(a);
    }

    function test_finalArt_passesTheArtCheckOnMainnet() public {
        vm.chainId(1);
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.allowPlaceholderArt = false;
        a.art[7] = bytes1(uint8(a.art[7]) & 0xfe); // not marked as the stand-in
        a.art[a.art.length - 1] ^= 0x01; // and not the stand-in's drawings either
        a.expectedArtSha256 = sha256(a.art); // the owner names the final file
        s.checkArt(a);
    }

    /// Audit run 3, QB-28: the stand-in rebuilt without its mark has other bytes and no flag. On
    /// mainnet only the file the owner names by its sha256 goes up.
    function test_refuses_unnamedArtOnMainnet() public {
        vm.chainId(1);
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.allowPlaceholderArt = false;
        a.art[7] = bytes1(uint8(a.art[7]) & 0xfe);
        a.art[a.art.length - 1] ^= 0x01; // a rebuilt stand-in: other bytes, no flag
        bytes memory why = bytes(
            "on mainnet, set EXPECTED_ART_SHA256 to the sha256 of the final art file (art/build/art.json, \"sha256\"), and use that file"
        );
        vm.expectRevert(why);
        s.checkArt(a);
        a.expectedArtSha256 = sha256("some other art file");
        vm.expectRevert(why);
        s.checkArt(a);
        vm.chainId(11155111); // on a test network it is just art
        a.expectedArtSha256 = 0;
        s.checkArt(a);
    }

    /// Audit run 2, H-16: clearing the one stand-in bit (by hand, or by an optimiser that drops the
    /// builder's mark from the stand-in files) must not get the robots onto mainnet.
    function test_refuses_standInArtOnMainnet_withItsMarkCleared() public {
        vm.chainId(1);
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.allowPlaceholderArt = false;
        a.art[7] = bytes1(uint8(a.art[7]) & 0xfe);
        assertEq(keccak256(a.art), s.STAND_IN_UNMARKED(), "the stand-in art changed: update STAND_IN_UNMARKED");
        vm.expectRevert(bytes("the art is the stand-in with its stand-in mark removed: put the final art in first"));
        s.checkArt(a);
        vm.chainId(11155111); // on a test network it is just art
        s.checkArt(a);
    }

    function test_refuses_aFileThatIsNotArt() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        a.art = bytes("not art");
        vm.expectRevert(bytes("ART_FILE is not an art file: build it with art/build_art.py"));
        s.deploy(a);
    }

    function test_refuses_artWithout512Boys() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        (a.art[14], a.art[15]) = (0x01, 0xff); // says 511
        vm.expectRevert(bytes("ART_FILE: no 512 combinations"));
        s.deploy(a);
    }

    function test_refuses_artWithTwoAlikeBoys() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        uint256 layers = uint8(a.art[11]);
        uint256 pos = (uint256(uint8(a.art[38])) << 8) | uint8(a.art[39]);
        for (uint256 l; l < layers; ++l) {
            a.art[pos + 300 * layers + l] = a.art[pos + 7 * layers + l]; // Boy 300's pieces = Boy 7's
        }
        vm.expectRevert(bytes("the art has two Boys with the same pieces: build it again with art/build_art.py"));
        s.deploy(a);
    }

    /// Art bigger than one data contract: one transaction per piece, read back across them.
    function test_bigArt_spreadsOverSeveralDataContracts() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        a.art = vm.readFileBinary(BIG_ART);
        uint256 pieces = ArtData.count(a.art.length, ArtData.CHUNK);
        assertGt(pieces, 1);
        _treasurySigns(a);
        DeployQuantumBoys.Deployment memory d = s.deploy(a);
        assertEq(vm.getNonce(deployer), 7 + pieces);
        assertEq(d.renderer.chunkCount(), pieces);
        _check(d, a, "");
    }

    /// The trial sale draws the Boy with the most to draw after a reveal, and refuses art too heavy
    /// to draw within one transaction's gas. (build_art.py can't make such a file small enough to
    /// test with: here every piece of 32 layers points at the same 16 KB drawing, so each Boy
    /// draws 512 KB from a 34 KB file.)
    function test_refuses_artTooHeavyToDrawInOneTransaction() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        a.art = _heavyArt(32, 16_000);
        _treasurySigns(a);
        vm.expectRevert(bytes("trial sale: the biggest Boy takes more than one transaction's gas to render"));
        s.deploy(a);
    }

    /// A valid art file with an unrevealed picture: `layers` layers of two pieces each, the 512
    /// Boys counting in binary over the first nine layers, and every piece drawing the same `size`
    /// bytes. Layout: header, layer table, piece tables, combinations, strings.
    function _heavyArt(uint256 layers, uint256 size) internal pure returns (bytes memory) {
        bytes memory viewBox = "0 0 1000 1000";
        bytes memory unrevealed = '<rect width="1000" height="1000" fill="#222"/>';
        uint256 lt = 40;
        uint256 pt = lt + layers * 16;
        uint256 ct = pt + layers * 32;
        uint256 vb = ct + 512 * layers;
        uint256 un = vb + viewBox.length;
        // "A" and "B" (the pieces), then 36 letters and digits (layer l is named by the two from l
        // on, so no two layers share a name), then the drawing
        uint256 name = un + unrevealed.length;
        uint256 drawing = name + 38;

        bytes memory tables;
        for (uint256 l; l < layers; ++l) {
            tables = bytes.concat(tables, abi.encodePacked(uint32(name + 2 + l), uint32(2), uint32(2), uint32(pt + l * 32)));
        }
        for (uint256 l; l < layers; ++l) {
            tables = bytes.concat(
                tables,
                abi.encodePacked(uint32(name), uint32(1), uint32(drawing), uint32(size)),
                abi.encodePacked(uint32(name + 1), uint32(1), uint32(drawing), uint32(size))
            );
        }
        bytes memory combos = new bytes(512 * layers);
        for (uint256 b; b < 512; ++b) {
            for (uint256 l; l < 9 && l < layers; ++l) {
                combos[b * layers + l] = bytes1(uint8((b >> l) & 1));
            }
        }
        bytes memory picture = new bytes(size);
        for (uint256 i; i < size; ++i) {
            picture[i] = " ";
        }
        return bytes.concat(
            abi.encodePacked(
                bytes4("QBA1"), uint32(0), uint32(layers), uint32(512), uint32(vb), uint32(viewBox.length),
                uint32(un), uint32(unrevealed.length), uint32(lt), uint32(ct)
            ),
            tables,
            combos,
            viewBox,
            unrevealed,
            "ABABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            picture
        );
    }

    function test_refuses_badMintDates() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        a.mintStart = vm.getBlockTimestamp();
        vm.expectRevert(bytes("MINT_START must be in the future (unix seconds)"));
        s.deploy(a);

        a = _inputs(true);
        a.mintStart = vm.getBlockTimestamp() * 1000; // milliseconds
        a.mintEnd = a.mintStart + 1;
        vm.expectRevert(bytes("MINT_START is over a year away: seconds, not milliseconds?"));
        s.deploy(a);

        a = _inputs(true);
        a.mintEnd = a.mintStart + 2 hours; // no time left for the public sale
        vm.expectRevert(bytes("MINT_END must be over 2 hours after MINT_START (two allowlist hours, then the public sale)"));
        s.deploy(a);

        a = _inputs(true);
        a.mintEnd = a.mintStart + 367 days;
        vm.expectRevert(bytes("MINT_END is over a year after MINT_START"));
        s.deploy(a);
    }

    function test_refuses_noDeployer() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        a.deployer = DEFAULT_SENDER;
        vm.expectRevert(bytes("no deployer: pass --sender or --account"));
        s.deploy(a);
    }

    function test_refuses_keysOfTheWrongShape() public {
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.slhPk = new bytes(33);
        vm.expectRevert(bytes("treasury SLH-DSA key: want the raw 32 bytes (PK.seed then PK.root)"));
        s.deploy(a);

        a = _inputs(false);
        a.slhSig = new bytes(7855);
        vm.expectRevert(bytes("treasury SLH-DSA signature: want the raw 7,856 bytes"));
        s.deploy(a);

        a = _inputs(false);
        a.falconSig = new bytes(1063);
        vm.expectRevert(bytes("treasury Falcon signature: wrong length"));
        s.deploy(a);

        a = _inputs(false);
        a.falconPk = _nistPk(1); // not converted
        vm.expectRevert(bytes("treasury Falcon key: wrong length"));
        s.deploy(a);

        a = _inputs(false);
        a.artistSlhPk = new bytes(31);
        vm.expectRevert(bytes("artist SLH-DSA key: want the raw 32 bytes (PK.seed then PK.root)"));
        s.deploy(a);

        a = _inputs(false);
        a.artistFalconPk = _nistPk(2); // not converted
        vm.expectRevert(bytes("artist Falcon key: wrong length"));
        s.deploy(a);
    }

    /// The artist's Seal must not share a key with the treasury (then a stolen key would open both,
    /// and with both keys the same, the "artist" would be the treasury itself).
    function test_refuses_anArtistOnTheTreasurysKeys() public {
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        a.artistFalconPk = a.falconPk;
        vm.expectRevert(bytes("the artist's Seal needs its own keys, not the treasury's"));
        s.deploy(a);
        a = _inputs(false);
        a.artistSlhPk = a.slhPk;
        vm.expectRevert(bytes("the artist's Seal needs its own keys, not the treasury's"));
        s.deploy(a);
        a = _inputs(true);
        a.artistFalconPk = a.falconPk;
        a.artistSlhPk = a.slhPk;
        vm.expectRevert(bytes("the artist's Seal needs its own keys, not the treasury's"));
        s.deploy(a);
    }

    /// Any transaction from the deployer after plan() moves the addresses the treasury signed for.
    function test_refuses_whenTheDeployersNonceMoved() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        _treasurySigns(a);
        vm.setNonce(deployer, 1);
        vm.expectRevert(
            bytes(
                "DryRunFalcon: the deployer's nonce moved since plan(), so the treasury signed for other addresses. Run plan() again and sign again"
            )
        );
        s.deploy(a);
    }

    function test_refuses_aPlanNonceAheadOfTheDeployer() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        a.planNonce = 5;
        vm.expectRevert(bytes("PLAN_NONCE is ahead of the deployer's nonce"));
        s.deploy(a);
    }

    /// The real SLH-DSA verifier refuses a treasury signature that isn't one: nothing launches.
    function test_refuses_aTreasurySignatureThatDoesNotVerify() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true); // no _treasurySigns
        vm.expectRevert(SealFactory.BadSignature.selector);
        s.deploy(a);
    }

    /// The rehearsal's Falcon stand-in costs what the real check does, so a multiplier that would
    /// push the treasury's creation past 2^24 gas is caught before anything is sent.
    function test_refuses_aTransactionThatWouldNotFitTheGasCap() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        _treasurySigns(a);
        a.gasMultiplierPct = 400;
        vm.expectRevert(
            bytes("treasury Seal: fits 2^24 gas, but not with forge's estimate multiplier; lower --gas-estimate-multiplier")
        );
        s.deploy(a);
    }

    /// Backstops while sending. With this repository's code they always hold, so each is made to
    /// fail on purpose (a faked answer, or a stand-in that burns gas) to show it stops the launch.
    function test_refuses_aTransactionOverTheGasCapItself() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        vm.mockFunction(p.factory, address(new SlowCall()), abi.encodeWithSelector(SealFactory.createSeal.selector));
        vm.expectRevert(bytes("treasury Seal: over the 2^24 gas cap per transaction"));
        s.deploy(a);
    }

    function test_refuses_aFactoryThatDigestsOtherwiseThanThePlan() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        vm.mockCall(p.factory, abi.encodeWithSelector(SealFactory.createDigest.selector), abi.encode(bytes32(uint256(1))));
        vm.etch(p.factory, ""); // the deploy must find the address empty
        vm.expectRevert(bytes("the factory's digest differs from the plan"));
        s.deploy(a);
    }

    function test_refuses_aTreasuryAwayFromItsPlannedAddress() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        vm.mockCall(p.factory, abi.encodeWithSelector(SealFactory.createSeal.selector), abi.encode(makeAddr("elsewhere")));
        vm.etch(p.factory, "");
        vm.expectRevert(bytes("treasury Seal not at its planned address"));
        s.deploy(a);
    }

    // ------------------------------------------------------------------ interrupted runs

    /// Audit run 3, QB-29: run again after a launch that finished (the operator thought it hadn't):
    /// refused, so no second collection is made by accident.
    function test_rerun_afterAFinishedLaunchIsRefused() public {
        (, DeployQuantumBoys.Inputs memory a) = _launch(false);
        a.keepEarlierCore = true;
        vm.expectRevert(
            bytes(
                "the deployer sent more transactions than planned before the art: an earlier run may have made QuantumBoys already. Look at the deployer's transactions; if it did, run verifyDeployment instead. If it didn't, set NEW_TAIL=true to deploy the art, the renderer and QuantumBoys"
            )
        );
        s.deploy(a);
    }

    /// Run again with the same plan, saying so: the four planned contracts and the treasury Seal
    /// are kept; the rest is deployed again and the result checks out.
    function test_rerun_keepsWhatIsAlreadyThere() public {
        (DeployQuantumBoys.Deployment memory d1, DeployQuantumBoys.Inputs memory a) = _launch(false);
        (a.keepEarlierCore, a.newTail) = (true, true);
        DeployQuantumBoys.Deployment memory d2 = s.deploy(a);
        assertEq(d2.falcon, d1.falcon);
        assertEq(address(d2.registry), address(d1.registry));
        assertEq(address(d2.factory), address(d1.factory));
        assertEq(address(d2.treasury), address(d1.treasury));
        assertTrue(address(d2.boys) != address(d1.boys));
    }

    /// A run that stopped after the two verifiers picks up at the registry.
    function test_resume_afterTheFirstTwoContracts() public {
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        vm.startBroadcast(deployer);
        new FalconVerifier();
        new SlhDsaVerifier();
        vm.stopBroadcast();
        assertEq(vm.getNonce(deployer), 2);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        DeployQuantumBoys.Deployment memory d = s.deploy(a);
        assertEq(address(d.registry), p.registry);
        assertEq(address(d.treasury), p.treasury);
    }

    /// Code from another build where a planned contract should be: refused, by name.
    function test_refuses_otherCodeAtAPlannedAddress() public {
        DeployQuantumBoys.Inputs memory a = _inputs(true);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        vm.etch(p.registry, type(SlhDsaVerifier).runtimeCode);
        a.keepEarlierCore = true;
        vm.expectRevert(bytes("VerifierRegistry: code differs from this build"));
        s.deploy(a);
    }

    /// Audit run 3, QB-27: a registry or factory already at its planned address is kept only if the
    /// operator says it was their own earlier run: its constructor can't be checked.
    function test_refuses_toKeepAnEarlierRegistryUnlessTold() public {
        DeployQuantumBoys.Inputs memory a = _inputs(false);
        DeployQuantumBoys.Plan memory p = _treasurySigns(a);
        uint8[] memory algs = new uint8[](2);
        (algs[0], algs[1]) = (1, 2);
        address[] memory launch = new address[](2);
        (launch[0], launch[1]) = (p.falcon, p.slh);
        vm.startBroadcast(deployer);
        new FalconVerifier();
        new SlhDsaVerifier();
        new VerifierRegistry(algs, launch);
        vm.stopBroadcast();
        vm.expectRevert(
            bytes(
                "VerifierRegistry: already at its planned address, made before this run. Check it was your own earlier run (the deployer's transaction at that nonce, with this repository's code), then set KEEP_EARLIER_CORE=true"
            )
        );
        s.deploy(a);
        vm.stopBroadcast(); // the refused run stopped inside its broadcast
        a.keepEarlierCore = true;
        DeployQuantumBoys.Deployment memory d = s.deploy(a);
        assertEq(address(d.registry), p.registry);
    }

    // ------------------------------------------------------------------ verifyDeployment catches

    function test_check_catchesAFrozenLaunchVerifier() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        // the stand-in's "signature" anyone can compute, so it can be proved broken on a canary key
        VerifierRegistry r = d.registry;
        bytes memory m = "forged";
        bytes memory sig = DryRunFalcon(d.falcon).sign(r.canaryKey(1, 0), m);
        address claimant = makeAddr("claimant");
        r.commit(r.commitmentFor(d.falcon, 0, m, sig, claimant));
        vm.roll(block.number + r.PROOF_DELAY());
        r.prove(d.falcon, 0, m, sig, claimant);
        _check(d, a, "Falcon verifier has been proved broken (frozen)");
    }

    function test_check_catchesATreasuryOnOtherKeys() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(false);
        a.slhPk = abi.encodePacked(keccak256("someone else's key"));
        _check(d, a, "treasury backup key is not the one given");
        a = _inputs(false);
        a.falconPk = s.falconKeyToCompact(_nistPk(2));
        _check(d, a, "treasury main key is not the one given");
    }

    /// Audit run 3, QB-25: the compiler writes an immutable in several places. A splitter whose
    /// getter copy of the treasury is honest but whose other copy (the one split() pays) points
    /// elsewhere used to pass as "this build". Now every copy must match.
    function test_check_catchesImmutableCopiesThatDiffer() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        address sp = address(d.splitter);
        bytes memory code = sp.code;
        bytes20 t = bytes20(address(d.treasury));
        uint256 found;
        uint256 last;
        for (uint256 i; i + 20 <= code.length; ++i) {
            bool same = true;
            for (uint256 k; k < 20 && same; ++k) {
                same = code[i + k] == t[k];
            }
            if (same) (found, last) = (found + 1, i);
        }
        assertGt(found, 1, "the treasury sits in more than one place");
        code[last + 19] ^= 0x01; // one copy now names another address
        vm.etch(sp, code);
        _check(d, a, "RoyaltySplitter: two copies of one immutable differ");
    }

    /// The renderer's values without getters: its code must equal a renderer made from the art. A
    /// renderer with one such value changed in every copy (so the copies agree and the getters still
    /// answer right) is refused.
    function test_check_rebuildsTheRendererFromTheArt() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        new DeployQuantumBoys().check(d, a, false); // a sound launch passes
        address r = address(d.renderer);
        bytes memory original = r.code;
        (bytes32 h, uint256 len, uint256 cs) = (d.renderer.artHash(), d.renderer.artLength(), d.renderer.chunkSize());
        string memory j = vm.readFile("out/QuantumBoysRenderer.sol/QuantumBoysRenderer.json");
        string memory refs = ".deployedBytecode.immutableReferences";
        string[] memory keys = vm.parseJsonKeys(j, refs);
        bool tried;
        for (uint256 i; i < keys.length && !tried; ++i) {
            bytes memory code = bytes.concat(original);
            string memory base = string.concat(refs, ".", keys[i]);
            for (uint256 k; vm.keyExistsJson(j, string.concat(base, "[", vm.toString(k), "]")); ++k) {
                uint256 st = vm.parseJsonUint(j, string.concat(base, "[", vm.toString(k), "].start"));
                uint256 l = vm.parseJsonUint(j, string.concat(base, "[", vm.toString(k), "].length"));
                code[st + l - 1] ^= 0x01; // every copy, the same way
            }
            vm.etch(r, code);
            if (d.renderer.artHash() == h && d.renderer.artLength() == len && d.renderer.chunkSize() == cs) {
                tried = true; // a value no getter shows
                _check(d, a, "renderer: its code differs from a renderer made from this art");
            }
            vm.etch(r, original);
        }
        assertTrue(tried, "the renderer has values without getters");
    }

    /// Audit run 3, QB-27: a Seal already at the artist's address must be on the artist's keys
    /// (a hostile factory constructor could have made it on others and taken the artist's half).
    function test_check_catchesAnArtistSealOnOtherKeys() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        address artistSeal = d.factory.sealAddress(
            Seal.Key(d.falcon, keccak256(a.artistFalconPk)), Seal.Key(d.slh, keccak256(a.artistSlhPk))
        );
        vm.etch(artistSeal, address(d.treasury).code); // a Seal clone, set up by nobody we know
        _check(d, a, "the artist's Seal already exists, on keys other than the artist's");
    }

    function test_check_catchesCodeThatIsNotThisBuild() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(false);
        bytes memory original = address(d.renderer).code;
        bytes memory code = bytes.concat(original);
        code[100] ^= 0x01; // same length, one byte off
        vm.etch(address(d.renderer), code);
        _check(d, a, "QuantumBoysRenderer: code differs from this build");
        vm.etch(address(d.renderer), type(SlhDsaVerifier).runtimeCode); // another contract altogether
        _check(d, a, "QuantumBoysRenderer: code differs from this build");
        vm.etch(address(d.renderer), hex"00"); // shorter than the build: refused before its immutables are read
        _check(d, a, "QuantumBoysRenderer: code differs from this build");
        vm.etch(address(d.renderer), original);
        // past an immutable: only the immutables themselves are skipped
        code = address(d.boys).code;
        code[code.length - 10] ^= 0x01; // in the metadata hash, which pins the sources
        vm.etch(address(d.boys), code);
        _check(d, a, "QuantumBoys: code differs from this build");
    }

    function test_check_catchesArtThatIsNotTheFile() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        address piece = d.renderer.chunks(0);
        bytes memory code = piece.code;
        code[code.length - 1] ^= 0x01;
        vm.etch(piece, code);
        _check(d, a, "renderer: an art data contract differs from the art file");
        code[code.length - 1] ^= 0x01;
        vm.etch(piece, code);
        _check(d, a, "");
        a.art[7] = bytes1(uint8(a.art[7]) ^ 0x01); // another art file
        _check(d, a, "renderer: not this art file");
    }

    function test_check_catchesStandInArtOnMainnet() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        vm.chainId(1);
        a.chainId = 1;
        _check(d, a, "renderer: stand-in art on mainnet");
    }

    function test_check_catchesATreasuryThatIsNotASealClone() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        vm.etch(address(d.treasury), d.factory.implementation().code);
        _check(d, a, "the treasury is not a Seal clone");
    }

    function test_check_catchesVerifiersThatAnswerWrong() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(false);
        bytes4 verify = IPQVerifier.verify.selector;
        uint256 snap = vm.snapshotState();
        vm.mockCall(d.falcon, abi.encodeWithSelector(verify), abi.encode(false)); // says no to all
        _check(d, a, "the Falcon verifier refuses NIST's test vector");
        vm.revertToState(snap);
        vm.clearMockedCalls();
        vm.mockCall(d.falcon, abi.encodeWithSelector(verify), abi.encode(true)); // says yes to all
        _check(d, a, "the Falcon verifier accepts an altered signature");
        vm.revertToState(snap);
        vm.clearMockedCalls();
        vm.mockCall(d.slh, abi.encodeWithSelector(verify), abi.encode(false));
        _check(d, a, "the SLH-DSA verifier refuses a known-good signature");
        vm.revertToState(snap);
        vm.clearMockedCalls();
        vm.mockCall(d.slh, abi.encodeWithSelector(verify), abi.encode(true));
        _check(d, a, "the SLH-DSA verifier accepts an altered signature");
    }

    function test_check_catchesAUsedTreasury() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        vm.record();
        d.treasury.nonce();
        (bytes32[] memory reads,) = vm.accesses(address(d.treasury));
        vm.store(address(d.treasury), reads[0], bytes32(uint256(1)));
        assertEq(d.treasury.nonce(), 1);
        _check(d, a, "treasury Seal already used");
    }

    function test_check_catchesOtherMintDates() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        a.mintEnd += 1;
        _check(d, a, "QuantumBoys mint dates");
    }

    function test_check_catchesTheWrongChain() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        a.chainId = 1;
        _check(d, a, "wrong chain: the RPC is not on EXPECTED_CHAIN_ID");
    }

    /// Backstops after the launch. With this repository's code they always hold (the code itself is
    /// compared first), so each is made to fail on purpose with a faked answer.
    function test_check_catchesWiringThatPointsElsewhere() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        address impl = d.factory.implementation();
        address other = makeAddr("other");
        vm.mockCall(address(d.factory), abi.encodeWithSignature("registry()"), abi.encode(other));
        _checkWith(d, a, "Seal factory: wrong registry");
        vm.mockCall(impl, abi.encodeWithSignature("factory()"), abi.encode(other));
        _checkWith(d, a, "Seal implementation: wrong wiring");
        vm.mockCall(impl, abi.encodeWithSignature("main()"), abi.encode(address(0), bytes32(0)));
        _checkWith(d, a, "Seal implementation can be set up");
        vm.mockCall(address(d.factory), abi.encodeWithSignature("isSeal(address)", address(d.treasury)), abi.encode(false));
        _checkWith(d, a, "treasury is not a factory Seal");
        vm.mockCall(address(d.boys), abi.encodeWithSignature("treasury()"), abi.encode(other));
        _checkWith(d, a, "QuantumBoys wiring");
    }

    /// The fee splitter is this build, and pays the treasury and the Seal on the artist's keys.
    function test_check_catchesAFeeSplitterThatIsNotThisBuildOrPointsElsewhere() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        address sp = address(d.splitter);
        bytes memory original = sp.code;
        bytes memory code = bytes.concat(original);
        code[code.length - 10] ^= 0x01;
        vm.etch(sp, code);
        _check(d, a, "RoyaltySplitter: code differs from this build");
        vm.etch(sp, original);

        address other = makeAddr("other");
        vm.mockCall(sp, abi.encodeWithSignature("artist()"), abi.encode(other));
        _checkWith(d, a, "fee splitter: not the treasury and the artist's Seal");
        vm.mockCall(sp, abi.encodeWithSignature("treasury()"), abi.encode(other));
        _checkWith(d, a, "fee splitter: not the treasury and the artist's Seal");
        // checked against other artist keys than the ones it was launched with
        a.artistSlhPk = abi.encodePacked(keccak256("someone else's slh-dsa key"));
        _check(d, a, "fee splitter: not the treasury and the artist's Seal");
    }

    /// The treasury waits the week both treasury keys signed for (TREASURY_ORDER_DELAY).
    function test_check_catchesATreasuryWaitOtherThanPlanned() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        assertEq(d.treasury.orderDelay(), s.TREASURY_ORDER_DELAY());
        vm.mockCall(address(d.treasury), abi.encodeWithSignature("orderDelay()"), abi.encode(uint64(3 days)));
        _checkWith(d, a, "treasury Seal's wait is not the planned one");
    }

    function test_check_catchesAVerifierTheRegistryDoesNotBack() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        VerifierRegistry.Entry memory e = d.registry.entry(d.slh);
        e.launch = false;
        vm.mockCall(address(d.registry), abi.encodeCall(VerifierRegistry.entry, (d.slh)), abi.encode(e));
        _checkWith(d, a, "SLH-DSA verifier is not a launch verifier for its algorithm");
        vm.mockCall(address(d.registry), abi.encodeWithSelector(VerifierRegistry.isTrustedFor.selector), abi.encode(false));
        _checkWith(d, a, "Falcon verifier is not trusted");
    }

    /// The trial sale: a Boy that does not seal, sale money that misses the treasury, a Boy that
    /// takes more than one transaction's gas to draw.
    function test_check_trialSaleCatchesWhatGoesWrong() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        vm.mockCall(address(d.boys), abi.encodeCall(QuantumBoys.isSealed, (1)), abi.encode(false));
        _checkWith(d, a, "trial sale: sealing");
        vm.deal(address(d.boys), 1); // stray ETH, which withdraw must take to the treasury...
        vm.mockCall(address(d.boys), abi.encodeCall(QuantumBoys.withdraw, ()), ""); // ...but it stays put
        _checkWith(d, a, "trial sale: the treasury did not get all of the money");
        vm.mockFunction(address(d.boys), address(new SlowCall()), abi.encodeCall(QuantumBoys.tokenURI, (1)));
        _checkWith(d, a, "trial sale: a Boy takes more than one transaction's gas to render");
    }

    /// Audit run 2, QB-20: anyone can send ETH to QuantumBoys' address before the launch. That must
    /// not make the fresh check refuse, and the trial sale still sees all the money go to the treasury.
    function test_check_strayEthDoesNotStopTheLaunch() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        vm.deal(address(d.boys), 1);
        _check(d, a, "");
    }

    function test_check_freshOnlyBeforeTheSale() public {
        (DeployQuantumBoys.Deployment memory d, DeployQuantumBoys.Inputs memory a) = _launch(true);
        vm.warp(d.boys.publicStart());
        address buyer = makeAddr("buyer");
        vm.prank(buyer, buyer);
        d.boys.mint(buyer, 1);
        _check(d, a, "QuantumBoys already used");
        DeployQuantumBoys v = new DeployQuantumBoys();
        v.check(v.deploymentOf(d.boys), a, false); // after the sale starts: FRESH=false
    }

    // ------------------------------------------------------------------ Falcon formats

    /// Standard Falcon-512 keys and detached signatures (as PQClean and liboqs write them), turned
    /// into the verifier's form: NIST's vectors verify; padded signatures too; altered ones don't.
    function test_falconStandardFormats_convertAndVerify() public {
        FalconVerifier v = new FalconVerifier();
        for (uint256 i; i < 5; ++i) {
            bytes memory pk = s.falconKeyToCompact(_nistPk(i));
            (bytes memory sig, bytes memory m) = _nistDetached(i);
            bytes memory compact = s.falconSigToCompact(sig);
            assertEq(pk.length, 1024);
            assertEq(compact.length, 1064);
            assertTrue(v.verify(pk, m, compact), "NIST vector, standard detached form");
            bytes memory padded = bytes.concat(sig, new bytes(666 - sig.length));
            assertEq(s.falconSigToCompact(padded), compact, "padded form");
            assertFalse(v.verify(pk, bytes.concat(m, hex"00"), compact));
            assertEq(s.falconKeyToCompact(pk), pk, "compact keys pass through");
            assertEq(s.falconSigToCompact(compact), compact, "compact signatures pass through");
        }
    }

    function test_falconStandardFormats_refuseOthers() public {
        (bytes memory sig,) = _nistDetached(0);
        bytes memory attached = bytes.concat(sig);
        attached[0] = 0x29; // the attached ("sm") header, not a detached signature
        vm.expectRevert(bytes("Falcon signature: want a standard detached one (header 0x39) or the compact 1,064 bytes"));
        s.falconSigToCompact(attached);

        bytes memory junk = bytes.concat(sig, new bytes(666 - sig.length));
        junk[665] = 0x01; // padding that isn't zero
        vm.expectRevert(bytes("trailing bytes"));
        s.falconSigToCompact(junk);

        bytes memory pk = _nistPk(0);
        pk[0] = 0x0a;
        vm.expectRevert(bytes("Falcon public key: want the standard 897 bytes (header 0x09) or the compact 1,024"));
        s.falconKeyToCompact(pk);
    }

    // ------------------------------------------------------------------ the environment path

    /// plan() then run() through environment variables and files, as forge runs them.
    function test_env_planThenRun() public {
        string memory dir = "deploy/.test";
        vm.createDir(dir, true);
        bytes memory slhPk = abi.encodePacked(keccak256("treasury slh-dsa public key"));
        bytes memory slhSig = bytes.concat(new bytes(7855), hex"02");
        vm.writeFileBinary(string.concat(dir, "/slh.pub"), slhPk);
        vm.writeFileBinary(string.concat(dir, "/slh.sig"), slhSig);
        vm.writeFileBinary(string.concat(dir, "/artist-slh.pub"), abi.encodePacked(keccak256("artist slh-dsa public key")));

        vm.setEnv("DRY_RUN", "true");
        vm.setEnv("ART_FILE", STAND_IN_ART);
        vm.setEnv("DEPLOYER", vm.toString(deployer));
        vm.setEnv("TREASURY_SLH_PK", string.concat(dir, "/slh.pub"));
        vm.setEnv("ARTIST_SLH_PK", string.concat(dir, "/artist-slh.pub"));
        s.plan();
        DeployQuantumBoys.Plan memory p = s.planned();
        assertEq(vm.readFileBinary("deploy/31337/sign-this.bin"), p.message);
        assertEq(vm.parseJsonAddress(vm.readFile("deploy/31337/plan.json"), ".treasurySeal"), p.treasury);
        assertEq(vm.parseJsonAddress(vm.readFile("deploy/31337/plan.json"), ".artistSeal"), p.artist);

        vm.setEnv("PLAN_NONCE", "0");
        vm.setEnv("MINT_START", vm.toString(vm.getBlockTimestamp() + 1 days));
        vm.setEnv("MINT_END", vm.toString(vm.getBlockTimestamp() + 8 days));
        vm.setEnv("TREASURY_SLH_SIG", string.concat(dir, "/slh.sig"));
        _accept(p.slh, slhPk, p.message, slhSig);
        s.run();
        DeployQuantumBoys.Deployment memory d = s.deployed();
        assertEq(address(d.treasury), p.treasury);

        vm.setEnv("QB_BOYS", vm.toString(address(d.boys)));
        s.verifyDeployment();
        assertEq(address(s.deployed().treasury), p.treasury);
        assertEq(s.deployed().splitter.artist(), p.artist);

        vm.removeFile(string.concat(dir, "/slh.pub"));
        vm.removeFile(string.concat(dir, "/artist-slh.pub"));
        vm.removeFile(string.concat(dir, "/slh.sig"));
        vm.removeFile("deploy/31337/sign-this.bin");
        vm.removeFile("deploy/31337/plan.json");
        vm.setEnv("DRY_RUN", "false");
    }
}
