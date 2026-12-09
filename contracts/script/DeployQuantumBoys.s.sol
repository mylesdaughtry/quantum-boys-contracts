// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Script, console2} from "forge-std/Script.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {_ZKNOX_NTT_Compact, _ZKNOX_NTT_Decompress} from "ETHFALCON/ZKNOX_falcon_utils.sol";
import {_ZKNOX_NTTFW_vectorized} from "ETHFALCON/ZKNOX_NTT_falcon.sol";
import {decompress_KAT, _decompress_sig} from "ETHFALCON/ZKNOX_falcon_encodings.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {FalconVerifier} from "../src/verifiers/FalconVerifier.sol";
import {SlhDsaVerifier} from "../src/verifiers/SlhDsaVerifier.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Seal} from "../src/seal/Seal.sol";
import {PQVerify} from "../src/seal/PQVerify.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {RoyaltySplitter} from "../src/RoyaltySplitter.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";
import {ArtData} from "./ArtData.sol";

/// DRY RUNS on a local chain only. Stands in for the Falcon verifier, because no Falcon signer runs
/// on the build machine. Anyone can compute its "signature". It burns `burn` gas per check, so a
/// rehearsal costs about what the real one will (the real check is about 4M gas).
contract DryRunFalcon is IPQVerifier {
    uint256 public immutable burn;

    constructor(uint256 burn_) {
        burn = burn_;
    }

    function sign(bytes memory publicKey, bytes memory message) public pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked("dry-run falcon", publicKey, message)));
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        uint256 start = gasleft();
        while (start - gasleft() < burn) {}
        return keccak256(signature) == keccak256(sign(publicKey, message));
    }
}

/// =================================================================================================
///  Quantum Boys v2: the whole launch, checked before anything is sent.
///
///  Order: Falcon verifier, SLH-DSA verifier, registry (those two as its launch verifiers), Seal
///  factory, treasury Seal, the art (one data contract per 24,575 bytes of art/build/art.bin),
///  renderer, QuantumBoys (which makes the fee splitter). Nobody gets any power over any of it: the
///  deployer is just whoever pays the gas.
///
///  The artist's half of the fee goes to the artist's Seal: the address that follows from the
///  artist's two public keys. That Seal need not exist at launch (the artist makes it later with
///  the wallet, from the same keys), and the artist signs nothing here.
///
///  The treasury Seal is created with a signature from each treasury key (proof of possession).
///  Those signatures cover the factory's address, which follows from the deployer's nonce, so:
///
///    1. plan()     sends nothing. Shows every address and writes deploy/<chain id>/sign-this.bin,
///                  the exact bytes both treasury keys must sign, plus plan.json.
///    2. sign       offline, with each treasury key (see the README).
///    3. run()      checks everything in a local simulation, then sends it all. forge only sends if
///                  every check passes, so a failed check sends nothing.
///    4. verifyDeployment()  re-checks the live contracts, read-only, before you announce them.
///
///  run() picks up where an earlier, interrupted run stopped: the first four contracts must sit at
///  their planned addresses (the signatures cover them); anything already there is checked and kept.
///  A treasury Seal someone else already created from the same signatures is the same Seal, so
///  that step is skipped.
///
///  Inputs (environment variables; files are read relative to contracts/):
///    EXPECTED_CHAIN_ID    the chain you mean (1 = Ethereum mainnet)
///    PLAN_NONCE           run() only: the nonce plan() printed
///    MINT_START, MINT_END run() and verifyDeployment(): unix seconds
///    ALLOWLIST_ROOT     run() and verifyDeployment(): the allowlist's Merkle root, as printed by
///                       `node script/allowlist.mjs <addresses.txt>`. Required on mainnet; elsewhere
///                       it may be left out (zero: nobody on the allowlist)
///    TREASURY_FALCON_PK   file: the treasury's Falcon-512 public key (897-byte standard form)
///    TREASURY_SLH_PK      file: the treasury's SLH-DSA-SHA2-128s public key (32 raw bytes)
///    TREASURY_FALCON_SIG  run() only. File: Falcon signature of sign-this.bin (standard detached)
///    TREASURY_SLH_SIG     run() only. File: SLH-DSA signature of sign-this.bin (7,856 bytes)
///    ARTIST_FALCON_PK     file: the artist's Falcon-512 public key (897-byte standard form)
///    ARTIST_SLH_PK        file: the artist's SLH-DSA-SHA2-128s public key (32 raw bytes)
///    QB_BOYS              verifyDeployment() only: the QuantumBoys address
///    optional: ART_FILE (default ../art/build/art.bin, made by art/build_art.py),
///              DEPLOYER (default: --sender), GAS_ESTIMATE_MULTIPLIER (default 130, as forge's),
///              ALLOW_PLACEHOLDER_ART (stand-in art, test networks only), DRY_RUN (local chain only),
///              FRESH (verifyDeployment: default true; false skips launch-state checks once the
///              sale has started)
/// =================================================================================================
contract DeployQuantumBoys is Script {
    uint8 internal constant FALCON = 1;
    uint8 internal constant SLH = 2;
    uint256 internal constant TX_GAS_CAP = 1 << 24; // EIP-7825
    uint256 internal constant DRY_RUN_FALCON_GAS = 4_000_000;
    bytes32 internal constant CREATE_TAG = keccak256("QuantumBoys/SealFactory/v2:create"); // as SealFactory
    /// How long the treasury Seal's main-key orders wait (a holder's default). Both treasury keys
    /// sign it with the rest of the launch message; the treasury can change it later with both keys.
    uint64 public constant TREASURY_ORDER_DELAY = 7 days;
    bytes internal constant DRY_RUN_FALCON_KEY = "dry-run treasury falcon key";
    bytes internal constant DRY_RUN_ARTIST_FALCON_KEY = "dry-run artist falcon key";
    string internal constant ART_FILE = "../art/build/art.bin";
    /// keccak256 of the stand-in art file (art/build/art.bin as the repository ships it) with its
    /// stand-in flag cleared. test/Deploy.t.sol fails if the stand-in (a copy is in test/data)
    /// stops matching it.
    bytes32 public constant STAND_IN_UNMARKED = 0xa2be8f1f52ffc3640e54048244f2bc4fb8ce6ed3b3ddf292e67c0b9a8a40afb6;
    string internal constant FALCON_VECTORS = "test/data/falcon512-kat.json";
    string internal constant SLH_VECTORS = "test/data/slhdsa128s-openssl.json";

    struct Inputs {
        bool dryRun;
        uint256 chainId;
        address deployer;
        uint256 planNonce;
        uint256 mintStart;
        uint256 mintEnd;
        bytes32 allowlistRoot;
        bool allowPlaceholderArt;
        uint256 gasMultiplierPct;
        bytes falconPk; // treasury main key, compact form (1,024 bytes)
        bytes slhPk; // treasury backup key, 32 bytes
        bytes falconSig; // compact form (1,064 bytes)
        bytes slhSig; // 7,856 bytes
        bytes artistFalconPk; // the artist's main key, compact form (1,024 bytes)
        bytes artistSlhPk; // the artist's backup key, 32 bytes
        bytes art; // art/build/art.bin
        bytes32 expectedArtSha256; // mainnet: the sha256 of the final art file (art/build/art.json, "sha256")
        bool keepEarlierCore; // keep a registry and factory an earlier run made (see _core)
        bool newTail; // deploy the art, renderer and QuantumBoys although the deployer sent more than planned
    }

    struct Plan {
        address falcon;
        address slh;
        address registry;
        address factory;
        address implementation;
        address treasury;
        address artist; // the artist's Seal (it may not exist yet)
        Seal.Key main;
        Seal.Key backup;
        bytes32 digest;
        bytes message; // what both treasury keys sign
    }

    struct Deployment {
        address falcon;
        address slh;
        VerifierRegistry registry;
        SealFactory factory;
        Seal treasury;
        QuantumBoysRenderer renderer;
        QuantumBoys boys;
        RoyaltySplitter splitter;
    }

    uint256 internal totalGas;
    Plan internal lastPlan;
    Deployment internal lastDeployment;

    /// What the last plan() / run() / verifyDeployment() worked out. The entry points themselves
    /// return nothing, so forge prints a refusal as plain text.
    function planned() external view returns (Plan memory) {
        return lastPlan;
    }

    function deployed() external view returns (Deployment memory) {
        return lastDeployment;
    }

    // ============================================================================ entry points

    /// Step 1. Sends nothing.
    function plan() external {
        Inputs memory inp = inputsFromEnv(false);
        _checkChain(inp);
        _checkDeployer(inp);
        _checkKeys(inp, false);
        checkArt(inp);
        Plan memory p = planFor(inp);
        lastPlan = p;

        string memory dir = string.concat("deploy/", vm.toString(block.chainid));
        vm.createDir(dir, true);
        vm.writeFileBinary(string.concat(dir, "/sign-this.bin"), p.message);
        string memory k = "plan";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeAddress(k, "deployer", inp.deployer);
        vm.serializeUint(k, "planNonce", inp.planNonce);
        vm.serializeAddress(k, "falconVerifier", p.falcon);
        vm.serializeAddress(k, "slhDsaVerifier", p.slh);
        vm.serializeAddress(k, "registry", p.registry);
        vm.serializeAddress(k, "sealFactory", p.factory);
        vm.serializeAddress(k, "treasurySeal", p.treasury);
        vm.serializeAddress(k, "artistSeal", p.artist);
        vm.serializeBytes32(k, "digest", p.digest);
        vm.writeJson(vm.serializeBytes(k, "signThis", p.message), string.concat(dir, "/plan.json"));

        console2.log("chain", block.chainid);
        console2.log("deployer", inp.deployer);
        console2.log("PLAN_NONCE", inp.planNonce);
        console2.log("Falcon verifier   ", p.falcon);
        console2.log("SLH-DSA verifier  ", p.slh);
        console2.log("registry          ", p.registry);
        console2.log("Seal factory      ", p.factory);
        console2.log("treasury Seal     ", p.treasury);
        console2.log("  its wait (days) ", uint256(TREASURY_ORDER_DELAY) / 1 days);
        console2.log("artist's Seal     ", p.artist);
        console2.log("  (half of the 10% fee goes here; the artist makes it later from the same keys)");
        uint256 artTxs = ArtData.count(inp.art.length, ArtData.CHUNK);
        console2.log(
            string.concat(
                "then the art (",
                vm.toString(artTxs),
                " data contract(s)), the renderer and QuantumBoys: ",
                vm.toString(7 + artTxs),
                " transactions in all"
            )
        );
        console2.log(string.concat("Both treasury keys sign ", dir, "/sign-this.bin (", vm.toString(p.message.length), " bytes):"));
        console2.logBytes(p.message);
        console2.log("Send nothing else from the deployer until run(): any transaction moves these addresses.");
    }

    /// Step 3. Checks everything in simulation, then forge sends it.
    function run() external {
        deploy(inputsFromEnv(true));
    }

    /// Step 4. Read-only.
    function verifyDeployment() external {
        Inputs memory inp = inputsFromEnv(false);
        Deployment memory d = deploymentOf(QuantumBoys(vm.envAddress("QB_BOYS")));
        check(d, inp, vm.envOr("FRESH", true));
        lastDeployment = d;
        _report(d);
    }

    // ============================================================================ inputs

    function inputsFromEnv(bool forRun) public view returns (Inputs memory inp) {
        inp.dryRun = vm.envOr("DRY_RUN", false);
        inp.chainId = inp.dryRun ? 31337 : vm.envUint("EXPECTED_CHAIN_ID");
        inp.deployer = vm.envOr("DEPLOYER", msg.sender);
        inp.planNonce = forRun ? vm.envUint("PLAN_NONCE") : vm.envOr("PLAN_NONCE", uint256(vm.getNonce(inp.deployer)));
        inp.mintStart = vm.envOr("MINT_START", uint256(0));
        inp.mintEnd = vm.envOr("MINT_END", uint256(0));
        inp.allowlistRoot = vm.envOr("ALLOWLIST_ROOT", bytes32(0));
        inp.allowPlaceholderArt = vm.envOr("ALLOW_PLACEHOLDER_ART", false);
        inp.art = vm.readFileBinary(vm.envOr("ART_FILE", ART_FILE));
        inp.expectedArtSha256 = vm.envOr("EXPECTED_ART_SHA256", bytes32(0));
        inp.keepEarlierCore = vm.envOr("KEEP_EARLIER_CORE", false);
        inp.newTail = vm.envOr("NEW_TAIL", false);
        inp.gasMultiplierPct = vm.envOr("GAS_ESTIMATE_MULTIPLIER", uint256(130));
        inp.falconPk =
            inp.dryRun ? DRY_RUN_FALCON_KEY : falconKeyToCompact(vm.readFileBinary(vm.envString("TREASURY_FALCON_PK")));
        inp.slhPk = vm.readFileBinary(vm.envString("TREASURY_SLH_PK"));
        inp.artistFalconPk = inp.dryRun
            ? DRY_RUN_ARTIST_FALCON_KEY
            : falconKeyToCompact(vm.readFileBinary(vm.envString("ARTIST_FALCON_PK")));
        inp.artistSlhPk = vm.readFileBinary(vm.envString("ARTIST_SLH_PK"));
        if (forRun) {
            if (!inp.dryRun) inp.falconSig = falconSigToCompact(vm.readFileBinary(vm.envString("TREASURY_FALCON_SIG")));
            inp.slhSig = vm.readFileBinary(vm.envString("TREASURY_SLH_SIG"));
        }
    }

    /// A Falcon-512 public key in the verifier's compact NTT form. Takes the standard 897-byte
    /// encoding (header 0x09, as PQClean and liboqs write it) or the compact form itself.
    function falconKeyToCompact(bytes memory key) public pure returns (bytes memory) {
        if (key.length == 1024) return key;
        require(
            key.length == 897 && key[0] == 0x09,
            "Falcon public key: want the standard 897 bytes (header 0x09) or the compact 1,024"
        );
        return abi.encodePacked(_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(_ZKNOX_NTT_Decompress(key, 1))));
    }

    /// A Falcon-512 signature in the verifier's compact form (salt, then s2). Takes the standard
    /// detached signature (header 0x39, 40-byte nonce, compressed s2, padded or not) or the compact
    /// form itself.
    function falconSigToCompact(bytes memory sig) public pure returns (bytes memory) {
        if (sig.length == 1064) return sig;
        require(
            sig.length > 41 && sig.length <= 666 && sig[0] == 0x39,
            "Falcon signature: want a standard detached one (header 0x39) or the compact 1,064 bytes"
        );
        bytes memory salt = new bytes(40);
        for (uint256 i; i < 40; ++i) {
            salt[i] = sig[i + 1];
        }
        return abi.encodePacked(salt, _ZKNOX_NTT_Compact(_decompress_sig(sig, 41)));
    }

    // ============================================================================ plan

    /// Where everything lands when the deployer sends from `planNonce`, and what the treasury signs.
    function planFor(Inputs memory inp) public view returns (Plan memory p) {
        p.falcon = vm.computeCreateAddress(inp.deployer, inp.planNonce);
        p.slh = vm.computeCreateAddress(inp.deployer, inp.planNonce + 1);
        p.registry = vm.computeCreateAddress(inp.deployer, inp.planNonce + 2);
        p.factory = vm.computeCreateAddress(inp.deployer, inp.planNonce + 3);
        p.implementation = vm.computeCreateAddress(p.factory, 1); // the factory's constructor makes it
        p.main = Seal.Key(p.falcon, keccak256(inp.falconPk));
        p.backup = Seal.Key(p.slh, keccak256(inp.slhPk));
        p.treasury = Clones.predictDeterministicAddress(p.implementation, keccak256(abi.encode(p.main, p.backup)), p.factory);
        p.artist = Clones.predictDeterministicAddress(
            p.implementation,
            keccak256(
                abi.encode(Seal.Key(p.falcon, keccak256(inp.artistFalconPk)), Seal.Key(p.slh, keccak256(inp.artistSlhPk)))
            ),
            p.factory
        );
        p.digest =
            keccak256(abi.encode(CREATE_TAG, block.chainid, p.factory, p.treasury, p.main, p.backup, TREASURY_ORDER_DELAY));
        p.message = PQVerify.message(p.digest);
    }

    // ============================================================================ deploy

    function deploy(Inputs memory inp) public returns (Deployment memory d) {
        _checkChain(inp);
        _checkDeployer(inp);
        _checkMintDates(inp);
        checkArt(inp);
        _checkKeys(inp, true);
        Plan memory p = planFor(inp);
        totalGas = 0;

        uint8[] memory algs = new uint8[](2);
        (algs[0], algs[1]) = (FALCON, SLH);
        address[] memory launch = new address[](2);
        (launch[0], launch[1]) = (p.falcon, p.slh);

        vm.startBroadcast(inp.deployer);
        d.falcon = _core(
            inp,
            0,
            p.falcon,
            inp.dryRun
                ? abi.encodePacked(type(DryRunFalcon).creationCode, abi.encode(DRY_RUN_FALCON_GAS))
                : type(FalconVerifier).creationCode,
            inp.dryRun ? "DryRunFalcon" : "FalconVerifier"
        );
        d.slh = _core(inp, 1, p.slh, type(SlhDsaVerifier).creationCode, "SlhDsaVerifier");
        d.registry = VerifierRegistry(
            _core(
                inp,
                2,
                p.registry,
                abi.encodePacked(type(VerifierRegistry).creationCode, abi.encode(algs, launch)),
                "VerifierRegistry"
            )
        );
        d.factory = SealFactory(
            _core(inp, 3, p.factory, abi.encodePacked(type(SealFactory).creationCode, abi.encode(p.registry)), "SealFactory")
        );
        require(
            d.factory.createDigest(p.main, p.backup, TREASURY_ORDER_DELAY) == p.digest,
            "the factory's digest differs from the plan"
        );

        d.treasury = Seal(payable(p.treasury));
        if (d.factory.isSeal(p.treasury)) {
            console2.log("treasury Seal: already created from these signatures, kept");
        } else {
            bytes memory falconSig = inp.dryRun ? DryRunFalcon(p.falcon).sign(inp.falconPk, p.message) : inp.falconSig;
            bytes memory data =
                abi.encodeCall(
                    SealFactory.createSeal,
                    (p.main, inp.falconPk, falconSig, p.backup, inp.slhPk, inp.slhSig, TREASURY_ORDER_DELAY)
                );
            uint256 g = gasleft();
            address t =
                d.factory.createSeal(p.main, inp.falconPk, falconSig, p.backup, inp.slhPk, inp.slhSig, TREASURY_ORDER_DELAY);
            _txFits(inp, "treasury Seal", g - gasleft(), data, false);
            require(t == p.treasury, "treasury Seal not at its planned address");
        }

        // The art, the renderer and QuantumBoys can't be resumed: a second run makes them again. So
        // if the deployer has already sent more than the launch plans up to here, an earlier run may
        // have finished, and running on would make a second collection (audit run 3, QB-29).
        require(
            inp.newTail || vm.getNonce(inp.deployer) <= inp.planNonce + 5,
            "the deployer sent more transactions than planned before the art: an earlier run may have made QuantumBoys already. Look at the deployer's transactions; if it did, run verifyDeployment instead. If it didn't, set NEW_TAIL=true to deploy the art, the renderer and QuantumBoys"
        );

        address[] memory chunks = new address[](ArtData.count(inp.art.length, ArtData.CHUNK));
        for (uint256 i; i < chunks.length; ++i) {
            chunks[i] = _create(
                inp,
                ArtData.initCode(ArtData.piece(inp.art, i, ArtData.CHUNK)),
                string.concat("art data ", vm.toString(i + 1), " of ", vm.toString(chunks.length))
            );
        }
        d.renderer = QuantumBoysRenderer(
            _create(
                inp,
                abi.encodePacked(
                    type(QuantumBoysRenderer).creationCode,
                    abi.encode(chunks, inp.art.length, ArtData.CHUNK, keccak256(inp.art))
                ),
                "renderer"
            )
        );
        d.boys = QuantumBoys(
            _create(
                inp,
                abi.encodePacked(
                    type(QuantumBoys).creationCode,
                    abi.encode(d.factory, d.renderer, p.treasury, p.artist, inp.mintStart, inp.mintEnd, inp.allowlistRoot)
                ),
                "QuantumBoys"
            )
        );
        vm.stopBroadcast();
        d.splitter = d.boys.royaltySplitter(); // QuantumBoys made it
        console2.log("gas for the whole launch, about", totalGas);

        check(d, inp, true);
        lastDeployment = d;
        _report(d);
    }

    // ============================================================================ checks before sending

    function _checkChain(Inputs memory inp) internal view {
        require(block.chainid == inp.chainId, "wrong chain: the RPC is not on EXPECTED_CHAIN_ID");
        if (inp.dryRun) require(block.chainid == 31337, "DRY_RUN uses a fake Falcon verifier: local chain (31337) only");
    }

    function _checkDeployer(Inputs memory inp) internal view {
        require(inp.deployer != DEFAULT_SENDER, "no deployer: pass --sender or --account");
        require(inp.planNonce <= vm.getNonce(inp.deployer), "PLAN_NONCE is ahead of the deployer's nonce");
    }

    function _checkMintDates(Inputs memory inp) internal view {
        uint256 t = vm.getBlockTimestamp();
        require(inp.mintStart > t, "MINT_START must be in the future (unix seconds)");
        require(inp.mintStart < t + 366 days, "MINT_START is over a year away: seconds, not milliseconds?");
        require(inp.mintEnd > inp.mintStart + 2 hours, "MINT_END must be over 2 hours after MINT_START (two allowlist hours, then the public sale)");
        if (block.chainid == 1) require(inp.allowlistRoot != 0, "ALLOWLIST_ROOT is missing: on mainnet the allowlist must be set (node script/allowlist.mjs)");
        require(inp.mintEnd <= inp.mintStart + 366 days, "MINT_END is over a year after MINT_START");
    }

    /// The art file, made by art/build_art.py. The Boy contract can never change its renderer, so
    /// the stand-in art never reaches mainnet. (The renderer checks the file's layout itself.)
    function checkArt(Inputs memory inp) public view {
        bytes memory art = inp.art;
        require(art.length >= 40 && bytes4(art) == "QBA1", "ART_FILE is not an art file: build it with art/build_art.py");
        _differentBoys(art);
        if (uint8(art[7]) & 1 == 0) {
            // flags (bytes 4-7): 1 is the stand-in. Clearing that one bit, by hand or by running the
            // stand-in files through an optimiser that drops the builder's mark, must not be enough.
            require(
                block.chainid != 1 || keccak256(art) != STAND_IN_UNMARKED,
                "the art is the stand-in with its stand-in mark removed: put the final art in first"
            );
            // A stand-in rebuilt without its mark has other bytes and no flag, so neither check
            // above sees it (audit run 3, QB-28). On mainnet the owner names the final art file by
            // its sha256 (build_art.py writes it to art.json), and only that file goes up.
            require(
                block.chainid != 1 || (inp.expectedArtSha256 != 0 && sha256(art) == inp.expectedArtSha256),
                "on mainnet, set EXPECTED_ART_SHA256 to the sha256 of the final art file (art/build/art.json, \"sha256\"), and use that file"
            );
            return;
        }
        require(
            block.chainid != 1,
            "the art is still the stand-in, and it can never be changed after deploy: put the final art in first"
        );
        require(
            inp.dryRun || inp.allowPlaceholderArt,
            "the art is still the stand-in: set ALLOW_PLACEHOLDER_ART=true for a test-network rehearsal"
        );
        console2.log("NOTE: stand-in art (allowed off mainnet only)");
    }

    /// No two of the 512 combinations alike.
    function _differentBoys(bytes memory art) internal pure {
        uint256 layers = _u32(art, 8);
        uint256 pos = _u32(art, 36);
        require(_u32(art, 12) == 512 && layers != 0 && pos + 512 * layers <= art.length, "ART_FILE: no 512 combinations");
        uint256[] memory h = new uint256[](512);
        for (uint256 i; i < 512; ++i) {
            bytes32 k;
            assembly ("memory-safe") {
                k := keccak256(add(add(art, 0x20), add(pos, mul(i, layers))), layers)
            }
            h[i] = uint256(k);
        }
        for (uint256 i = 1; i < 512; ++i) {
            uint256 v = h[i];
            uint256 j = i;
            for (; j > 0 && h[j - 1] > v; --j) {
                h[j] = h[j - 1];
            }
            h[j] = v;
        }
        for (uint256 i = 1; i < 512; ++i) {
            require(h[i] != h[i - 1], "the art has two Boys with the same pieces: build it again with art/build_art.py");
        }
    }

    function _u32(bytes memory b, uint256 pos) internal pure returns (uint256 v) {
        for (uint256 i; i < 4; ++i) {
            v = (v << 8) | uint8(b[pos + i]);
        }
    }

    function _checkKeys(Inputs memory inp, bool withSigs) internal pure {
        if (!inp.dryRun) require(inp.falconPk.length == 1024, "treasury Falcon key: wrong length");
        require(inp.slhPk.length == 32, "treasury SLH-DSA key: want the raw 32 bytes (PK.seed then PK.root)");
        if (!inp.dryRun) require(inp.artistFalconPk.length == 1024, "artist Falcon key: wrong length");
        require(inp.artistSlhPk.length == 32, "artist SLH-DSA key: want the raw 32 bytes (PK.seed then PK.root)");
        require(
            keccak256(inp.artistFalconPk) != keccak256(inp.falconPk) && keccak256(inp.artistSlhPk) != keccak256(inp.slhPk),
            "the artist's Seal needs its own keys, not the treasury's"
        );
        if (!withSigs) return;
        if (!inp.dryRun) require(inp.falconSig.length == 1064, "treasury Falcon signature: wrong length");
        require(inp.slhSig.length == 7856, "treasury SLH-DSA signature: want the raw 7,856 bytes");
    }

    // ============================================================================ checks after (and in verifyDeployment)

    /// Everything that must hold for the launch. `fresh`: also that nothing has been used yet, and a
    /// trial sale in a throwaway copy of the chain (mint, seal, pay out, render).
    function check(Deployment memory d, Inputs memory inp, bool fresh) public {
        require(block.chainid == inp.chainId, "wrong chain: the RPC is not on EXPECTED_CHAIN_ID");
        address impl = d.factory.implementation();

        // 1. Each address holds the code built from this repository.
        _sameCode(d.falcon, inp.dryRun ? "DryRunFalcon" : "FalconVerifier");
        _sameCode(d.slh, "SlhDsaVerifier");
        _sameCode(address(d.registry), "VerifierRegistry");
        _sameCode(address(d.factory), "SealFactory");
        _sameCode(impl, "Seal");
        _sameCode(address(d.renderer), "QuantumBoysRenderer");
        _sameCode(address(d.boys), "QuantumBoys");
        _sameCode(address(d.splitter), "RoyaltySplitter");
        require(
            keccak256(address(d.treasury).code)
                == keccak256(abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3")),
            "the treasury is not a Seal clone"
        );

        // 2. The verifiers accept known-good signatures and refuse them altered.
        if (!inp.dryRun) _falconKnownAnswer(d.falcon);
        _slhKnownAnswer(d.slh);

        // 3. Registry: our two verifiers, launch, trusted, not frozen. Bounties launch empty, but
        //    anyone may add to them, so they are shown, not required.
        _launch(d.registry, d.falcon, FALCON, "Falcon verifier");
        _launch(d.registry, d.slh, SLH, "SLH-DSA verifier");
        console2.log("bounty on the Falcon verifier (wei) ", d.registry.bountyOf(d.falcon));
        console2.log("bounty on the SLH-DSA verifier (wei)", d.registry.bountyOf(d.slh));

        // 4. Factory and the Seal implementation.
        require(address(d.factory.registry()) == address(d.registry), "Seal factory: wrong registry");
        require(
            address(Seal(payable(impl)).registry()) == address(d.registry) && Seal(payable(impl)).factory() == address(d.factory),
            "Seal implementation: wrong wiring"
        );
        (, bytes32 implKey) = Seal(payable(impl)).main();
        require(implKey == bytes32(uint256(1)), "Seal implementation can be set up");

        // 5. Treasury: a factory Seal on the treasury's keys.
        require(d.factory.isSeal(address(d.treasury)), "treasury is not a factory Seal");
        (address mv, bytes32 mk) = d.treasury.main();
        (address bv, bytes32 bk) = d.treasury.backup();
        require(mv == d.falcon && mk == keccak256(inp.falconPk), "treasury main key is not the one given");
        require(bv == d.slh && bk == keccak256(inp.slhPk), "treasury backup key is not the one given");
        if (fresh) {
            require(
                d.treasury.nonce() == 0 && d.treasury.runs() == 0 && d.treasury.epoch() == 0 && !d.treasury.lockedDown()
                    && d.treasury.pendingRecovery().readyAt == 0,
                "treasury Seal already used"
            );
            require(d.treasury.orderDelay() == TREASURY_ORDER_DELAY, "treasury Seal's wait is not the planned one");
        }

        // 6. The art: the renderer holds exactly this art file, in data contracts that can't be
        //    called (each starts with STOP).
        QuantumBoysRenderer r = d.renderer;
        require(
            r.artHash() == keccak256(inp.art) && r.artLength() == inp.art.length && r.chunkSize() == ArtData.CHUNK
                && r.chunkCount() == ArtData.count(inp.art.length, ArtData.CHUNK),
            "renderer: not this art file"
        );
        for (uint256 i; i < r.chunkCount(); ++i) {
            require(
                keccak256(r.chunks(i).code) == keccak256(ArtData.code(ArtData.piece(inp.art, i, ArtData.CHUNK))),
                "renderer: an art data contract differs from the art file"
            );
        }
        require(block.chainid != 1 || !r.standIn(), "renderer: stand-in art on mainnet");
        // Most of the renderer's fixed values (where each table sits in the art file) have no
        // getter. A renderer made here, from the same art data contracts, must have exactly the
        // same code, so none of them can differ (audit run 3, QB-25).
        {
            address[] memory cs = new address[](r.chunkCount());
            for (uint256 i; i < cs.length; ++i) {
                cs[i] = address(r.chunks(i));
            }
            uint256 snap = vm.snapshotState();
            bytes32 rebuilt = keccak256(address(new QuantumBoysRenderer(cs, inp.art.length, ArtData.CHUNK, keccak256(inp.art))).code);
            vm.revertToState(snap);
            require(keccak256(address(r).code) == rebuilt, "renderer: its code differs from a renderer made from this art");
        }

        // 7. QuantumBoys.
        require(
            address(d.boys.sealFactory()) == address(d.factory) && address(d.boys.renderer()) == address(d.renderer)
                && d.boys.treasury() == address(d.treasury),
            "QuantumBoys wiring"
        );
        require(d.boys.mintStart() == inp.mintStart && d.boys.mintEnd() == inp.mintEnd, "QuantumBoys mint dates");
        require(d.boys.allowlistRoot() == inp.allowlistRoot, "QuantumBoys allowlist root");

        // 8. The fee: half to the treasury, half to the artist's Seal (the one on the artist's keys).
        address artistSeal = d.factory.sealAddress(
            Seal.Key(d.falcon, keccak256(inp.artistFalconPk)), Seal.Key(d.slh, keccak256(inp.artistSlhPk))
        );
        require(
            d.splitter.treasury() == address(d.treasury) && d.splitter.artist() == artistSeal,
            "fee splitter: not the treasury and the artist's Seal"
        );
        if (fresh && artistSeal.code.length != 0) {
            // Made before the sale: it must be the artist's own, on the artist's keys. A factory
            // whose constructor made it on other keys would take the artist's half for good
            // (audit run 3, QB-27).
            (address amv, bytes32 amk) = Seal(payable(artistSeal)).main();
            (address abv, bytes32 abk) = Seal(payable(artistSeal)).backup();
            require(
                d.factory.isSeal(artistSeal) && amv == d.falcon && amk == keccak256(inp.artistFalconPk) && abv == d.slh
                    && abk == keccak256(inp.artistSlhPk),
                "the artist's Seal already exists, on keys other than the artist's"
            );
        }
        if (fresh) {
            // Fresh means no Boy minted yet. Its balance can't tell: anyone can send ETH to its
            // address, even before it exists, and that alone must not stop the launch.
            require(d.boys.totalMinted() == 0, "QuantumBoys already used");
            _trialSale(d, inp);
        }
    }

    /// In a throwaway copy of the chain: two Boys sold, one straight into the treasury Seal (sealed),
    /// one to a plain wallet (not sealed); the treasury gets all of the money; both Boys render
    /// within one transaction's gas, and so does the biggest Boy after a reveal.
    function _trialSale(Deployment memory d, Inputs memory inp) internal {
        uint256 snap = vm.snapshotState();
        address buyer = address(uint160(uint256(keccak256("Quantum Boys deploy check: buyer"))));
        vm.deal(buyer, 1 ether);
        if (vm.getBlockTimestamp() < d.boys.publicStart()) vm.warp(d.boys.publicStart());
        uint256 t0 = address(d.treasury).balance;
        uint256 extra = address(d.boys).balance - d.boys.proceedsOwed(); // ETH someone sent it, if any
        uint256 price = d.boys.PRICE();
        vm.prank(buyer, buyer);
        d.boys.mint{value: price}(address(d.treasury), 1);
        vm.prank(buyer, buyer);
        d.boys.mint{value: price}(buyer, 1);
        require(d.boys.isSealed(1) && !d.boys.isSealed(2), "trial sale: sealing");
        if (address(d.boys).balance > d.boys.proceedsOwed()) d.boys.withdraw(); // minting is free
        require(
            address(d.treasury).balance - t0 == extra + 2 * price, "trial sale: the treasury did not get all of the money"
        );
        for (uint256 n = 1; n <= 2; ++n) {
            uint256 g = gasleft();
            d.boys.tokenURI(n);
            require(g - gasleft() < TX_GAS_CAP, "trial sale: a Boy takes more than one transaction's gas to render");
        }
        // After a reveal: the Boy with the most to draw, dormant (picture and hover page) and sealed.
        uint256 biggest = _biggestBoy(inp.art);
        bytes32 seed = keccak256("Quantum Boys deploy check: reveal");
        uint256 id = 1;
        while (d.renderer.comboOf(id, seed) != biggest) {
            ++id;
        }
        for (uint256 s; s < 2; ++s) {
            uint256 g = gasleft();
            d.renderer.tokenURI(id, seed, s == 1);
            require(g - gasleft() < TX_GAS_CAP, "trial sale: the biggest Boy takes more than one transaction's gas to render");
        }
        vm.revertToState(snap);
    }

    /// The combination whose pieces' drawings add up to the most bytes.
    function _biggestBoy(bytes memory art) internal pure returns (uint256 best) {
        uint256 layers = _u32(art, 8);
        uint256 layerTable = _u32(art, 32);
        uint256 combos = _u32(art, 36);
        uint256 most;
        for (uint256 i; i < 512; ++i) {
            uint256 size;
            for (uint256 l; l < layers; ++l) {
                uint256 table = _u32(art, layerTable + l * 16 + 12);
                size += _u32(art, table + uint8(art[combos + i * layers + l]) * 16 + 12);
            }
            if (size > most) (most, best) = (size, i);
        }
    }

    function _launch(VerifierRegistry registry, address v, uint8 alg, string memory what) internal view {
        VerifierRegistry.Entry memory e = registry.entry(v);
        require(e.alg == alg && e.launch, string.concat(what, " is not a launch verifier for its algorithm"));
        require(!e.frozen, string.concat(what, " has been proved broken (frozen)"));
        require(e.codehash == v.codehash && registry.isTrustedFor(v, alg), string.concat(what, " is not trusted"));
    }

    /// NIST's first Falcon-512 test vector, converted the way a wallet would; then altered.
    function _falconKnownAnswer(address v) internal view {
        string memory j = vm.readFile(FALCON_VECTORS);
        bytes memory nistPk = vm.parseJsonBytes(j, ".v[0].pk");
        (uint256[] memory h, uint256[] memory s2, bytes memory salt, bytes memory m) =
            decompress_KAT(nistPk, vm.parseJsonBytes(j, ".v[0].sm"), vm.parseJsonUint(j, ".v[0].mlen"));
        bytes memory pk = abi.encodePacked(_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(h)));
        bytes memory sig = abi.encodePacked(salt, _ZKNOX_NTT_Compact(s2));
        require(keccak256(falconKeyToCompact(nistPk)) == keccak256(pk), "Falcon key conversion");
        require(PQVerify.checkRaw(v, pk, m, sig), "the Falcon verifier refuses NIST's test vector");
        sig[1063] ^= 0x01;
        require(!PQVerify.checkRaw(v, pk, m, sig), "the Falcon verifier accepts an altered signature");
    }

    /// A signature OpenSSL made (pure SLH-DSA, empty context: what the treasury's tool makes too).
    function _slhKnownAnswer(address v) internal view {
        string memory j = vm.readFile(SLH_VECTORS);
        uint256 i;
        while (vm.parseJsonBytes(j, string.concat(".cases[", vm.toString(i), "].message")).length == 0) ++i;
        string memory c = string.concat(".cases[", vm.toString(i), "]");
        bytes memory pk = vm.parseJsonBytes(j, string.concat(c, ".pk"));
        bytes memory m = vm.parseJsonBytes(j, string.concat(c, ".message"));
        bytes memory sig = vm.parseJsonBytes(j, string.concat(c, ".signature"));
        require(PQVerify.checkRaw(v, pk, m, sig), "the SLH-DSA verifier refuses a known-good signature");
        sig[7855] ^= 0x01;
        require(!PQVerify.checkRaw(v, pk, m, sig), "the SLH-DSA verifier accepts an altered signature");
    }

    /// Runtime code equals this repository's build, except at the immutables. The compiler writes
    /// each immutable in several places; every place must hold the same value, so the getter
    /// checks in check() (and the exact rebuilds in _rebuiltSame) prove every copy, not only the
    /// one the getter reads (audit run 3, QB-25). The metadata hash at the end pins the sources.
    function _sameCode(address a, string memory name) internal view {
        string memory file = keccak256(bytes(name)) == keccak256("DryRunFalcon") ? "DeployQuantumBoys.s" : name;
        string memory artifact = string.concat("out/", file, ".sol/", name, ".json");
        string memory j = vm.readFile(artifact);
        bytes memory want = vm.parseJsonBytes(j, ".deployedBytecode.object");
        bytes memory got = a.code;
        require(got.length == want.length, string.concat(name, ": code differs from this build"));
        string memory refs = ".deployedBytecode.immutableReferences";
        if (vm.keyExistsJson(j, refs)) {
            string[] memory keys = vm.parseJsonKeys(j, refs);
            for (uint256 i; i < keys.length; ++i) {
                string memory base = string.concat(refs, ".", keys[i]);
                uint256 first = vm.parseJsonUint(j, string.concat(base, "[0].start"));
                for (uint256 r; vm.keyExistsJson(j, string.concat(base, "[", vm.toString(r), "]")); ++r) {
                    string memory e = string.concat(base, "[", vm.toString(r), "]");
                    uint256 st = vm.parseJsonUint(j, string.concat(e, ".start"));
                    uint256 len = vm.parseJsonUint(j, string.concat(e, ".length"));
                    for (uint256 b; b < len; ++b) {
                        require(got[st + b] == got[first + b], string.concat(name, ": two copies of one immutable differ"));
                        want[st + b] = got[first + b];
                    }
                }
            }
        }
        require(keccak256(got) == keccak256(want), string.concat(name, ": code differs from this build"));
    }

    function deploymentOf(QuantumBoys boys) public view returns (Deployment memory d) {
        d.boys = boys;
        d.factory = boys.sealFactory();
        d.registry = d.factory.registry();
        d.treasury = Seal(payable(boys.treasury()));
        (d.falcon,) = d.treasury.main();
        (d.slh,) = d.treasury.backup();
        d.renderer = QuantumBoysRenderer(address(boys.renderer()));
        d.splitter = boys.royaltySplitter();
    }

    // ============================================================================ sending

    /// One of the four contracts the treasury's signatures cover: it must land at its planned
    /// address. Already there from an earlier run: kept, if it is this build. The registry and the
    /// factory are kept only if the operator says so (KEEP_EARLIER_CORE): their code can be checked,
    /// but not what their constructor did. Whoever could send from the deployer before this run
    /// could have run a different constructor that left extra state behind, such as a Seal at the
    /// artist's address on other keys (audit run 3, QB-27). The verifiers keep no state.
    function _core(Inputs memory inp, uint256 i, address planned, bytes memory init, string memory what)
        internal
        returns (address)
    {
        if (planned.code.length != 0) {
            require(
                i < 2 || inp.keepEarlierCore,
                string.concat(
                    what,
                    ": already at its planned address, made before this run. Check it was your own earlier run (the deployer's transaction at that nonce, with this repository's code), then set KEEP_EARLIER_CORE=true"
                )
            );
            _sameCode(planned, what);
            console2.log(string.concat(what, ": already deployed by an earlier run, kept"));
            return planned;
        }
        require(
            vm.getNonce(inp.deployer) == inp.planNonce + i,
            string.concat(
                what,
                ": the deployer's nonce moved since plan(), so the treasury signed for other addresses. Run plan() again and sign again"
            )
        );
        address a = _create(inp, init, what);
        require(a == planned, string.concat(what, ": not at its planned address"));
        return a;
    }

    function _create(Inputs memory inp, bytes memory init, string memory what) internal returns (address a) {
        uint256 g = gasleft();
        assembly ("memory-safe") {
            a := create(0, add(init, 0x20), mload(init))
            if iszero(a) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
        }
        _txFits(inp, what, g - gasleft(), init, true);
    }

    /// Execution gas plus intrinsic gas (calldata, initcode, the EIP-7623 floor), times forge's
    /// estimate multiplier, must fit EIP-7825's cap of 2^24 gas per transaction.
    function _txFits(Inputs memory inp, string memory what, uint256 execGas, bytes memory data, bool isCreate) internal {
        uint256 zeros;
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        uint256 nonzeros = data.length - zeros;
        uint256 intrinsic = 21_000 + zeros * 4 + nonzeros * 16;
        if (isCreate) intrinsic += 32_000 + 2 * ((data.length + 31) / 32);
        uint256 floor = 21_000 + 10 * (zeros + 4 * nonzeros);
        uint256 total = intrinsic + execGas > floor ? intrinsic + execGas : floor;
        uint256 limit = total * inp.gasMultiplierPct / 100;
        totalGas += total;
        console2.log(string.concat(what, ": gas about"), total, "gas limit forge will ask for", limit);
        require(total <= TX_GAS_CAP, string.concat(what, ": over the 2^24 gas cap per transaction"));
        require(
            limit <= TX_GAS_CAP,
            string.concat(what, ": fits 2^24 gas, but not with forge's estimate multiplier; lower --gas-estimate-multiplier")
        );
    }

    function _report(Deployment memory d) internal view {
        console2.log("== checked ==");
        console2.log("Falcon verifier   ", d.falcon);
        console2.log("SLH-DSA verifier  ", d.slh);
        console2.log("registry          ", address(d.registry));
        console2.log("Seal factory      ", address(d.factory));
        console2.log("Seal implementation", d.factory.implementation());
        console2.log("treasury Seal     ", address(d.treasury));
        console2.log("renderer          ", address(d.renderer));
        console2.log("  art file keccak256", vm.toString(d.renderer.artHash()));
        console2.log("  art data contracts", d.renderer.chunkCount());
        console2.log("QuantumBoys       ", address(d.boys));
        console2.log("fee splitter      ", address(d.splitter));
        console2.log("  artist's Seal   ", d.splitter.artist());
        console2.log("== not checkable on chain, check by hand ==");
        console2.log("- That this repository is the audited one (the code checks compare against this build).");
        console2.log("- Who holds the treasury keys, and that the backup key is stored apart from the main key.");
        console2.log("- That the artist holds the artist's two keys (their Seal's address follows from them).");
        console2.log("- That the treasury's Falcon signer is a standard Falcon-512 (round 3) one.");
    }
}
