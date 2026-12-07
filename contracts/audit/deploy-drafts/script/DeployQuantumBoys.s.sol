// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Script, console2} from "forge-std/Script.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {IQuantumBoysRenderer} from "../src/interfaces/IQuantumBoysRenderer.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {MockPQVerifier} from "../test/mocks/MockPQVerifier.sol";

/// DRY RUNS only: MockPQVerifier's forgeable test "signature", plus a configurable gas burn so a
/// rehearsal can use the real verifier's cost (README: ~1.4M-3.8M gas per Falcon verify).
contract DryRunVerifier is IPQVerifier {
    bytes32 public immutable domain;
    uint256 public immutable burn;

    constructor(string memory name, uint256 burn_) {
        domain = keccak256(bytes(name));
        burn = burn_;
    }

    /// Same 40-byte forgeable test "signature" as test/mocks/MockPQVerifier.sol.
    function sign(bytes memory publicKey, bytes memory message) public view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(domain, publicKey, message)), bytes8(0x5151515151515151));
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

/// Stand-in treasury for DRY RUNS only (a plain payable contract).
contract DryRunTreasury {
    receive() external payable {}
}

/// =============================================================================================
///  Quantum Boys: full deployment, with every deploy-ops must-do asserted on-chain.
///
///  Order (chosen to keep the deployer's ECDSA window over the registry as short as possible):
///    1 canary  2 registry(verifiers + KATs)  3 factory  4 governor Seal (createSeal)
///    5 registry.setGovernor  6 renderer  7 QuantumBoys
///  Steps 2-5 are four consecutive transactions from the same deployer; until step 5 lands,
///  the deployer key alone decides who governs the verifiers.
///
///  forge runs `run()` in a local simulation first and only broadcasts if every assertion below
///  passes, so a failed check sends nothing. After the real broadcast, run `verifyDeployment()`
///  against the live chain (same assertions, read-only) before announcing the addresses.
///
///  DRY RUN (local anvil only, mocks allowed):
///    anvil --hardfork osaka &
///    DRY_RUN=true forge script script/DeployQuantumBoys.s.sol --rpc-url http://127.0.0.1:8545 \
///        --broadcast --unlocked --sender 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 --slow
///  REAL:
///    1. forge script ... --sig "plan()" --rpc-url <url> --sender <deployer>
///       prints the governor createDigest for the deployer's CURRENT nonce. The governor's
///       Falcon key signs it offline; write the signature to GOV_POSSESSION_SIG_FILE.
///    2. forge script ... --rpc-url <url> --broadcast --account <deployer> --slow
///    3. forge script ... --sig "verifyDeployment()" --rpc-url <url>   (addresses from env)
///  Use --slow so a failed transaction stops the sequence instead of leaving later ones
///  pointing at an address with no code.
/// =============================================================================================
contract DeployQuantumBoys is Script {
    // ---------------------------------------------------------------- pinned values
    string internal constant LABEL = "Quantum Boys Canary v1";
    uint8 internal constant FALCON = 1;
    uint256 internal constant TX_GAS_CAP = 1 << 24; // EIP-7825
    uint256 internal constant EIP170 = 24_576;
    bytes32 internal constant CREATE_TAG = keccak256("QB-SEAL-v1:create");

    struct Cfg {
        bool dryRun;
        address deployer;
        address payable treasury;
        uint256 mintStart;
        uint256 gasMultiplierPct; // forge --gas-estimate-multiplier (default 130)
        address falcon;
        bytes32 falconCodehash;
        VerifierRegistry.KnownAnswer falconKat;
        uint8 backupAlg;
        address backup;
        bytes32 backupCodehash;
        VerifierRegistry.KnownAnswer backupKat;
        bytes govPk;
        uint8 govBackupAlg;
        bytes32 govBackupKeyHash;
        bytes govSig;
        string rendererArtifact;
        bytes32 rendererCodehash;
    }

    struct Deployed {
        QuantumBoysCanary canary;
        VerifierRegistry registry;
        SealFactory factory;
        Seal governor;
        IQuantumBoysRenderer renderer;
        QuantumBoys boys;
    }

    Cfg internal c;
    Deployed internal d;
    string[] internal notAsserted;

    // ================================================================ entry points

    /// Prints the predicted addresses and the digest the governor's Falcon key must sign.
    function plan() external {
        _load(false);
        (address f, address impl, address gov, bytes32 digest) = _predictGovernor(vm.getNonce(c.deployer));
        console2.log("deployer", c.deployer, "nonce", vm.getNonce(c.deployer));
        console2.log("factory (predicted)", f);
        console2.log("seal implementation (predicted)", impl);
        console2.log("governor Seal (predicted)", gov);
        console2.log("governor must Falcon-sign this createDigest:");
        console2.logBytes32(digest);
    }

    function run() external {
        _load(true);
        _preflight();

        uint256 n0 = vm.getNonce(c.deployer);
        (address predFactory, address predImpl, address predGov, bytes32 digest) = _predictGovernor(n0);
        if (c.dryRun) c.govSig = DryRunVerifier(c.falcon).sign(c.govPk, abi.encodePacked(digest));
        require(c.govSig.length != 0, "no governor possession signature: run plan(), sign, set GOV_POSSESSION_SIG_FILE");

        VerifierRegistry.KnownAnswer[] memory kats = new VerifierRegistry.KnownAnswer[](2);
        (kats[0], kats[1]) = (c.falconKat, c.backupKat);
        uint8[] memory algs = new uint8[](2);
        (algs[0], algs[1]) = (FALCON, c.backupAlg);
        address[] memory vs = new address[](2);
        (vs[0], vs[1]) = (c.falcon, c.backup);

        _assertKatGas(algs, vs, kats);
        _assertTreasuryAcceptsEth(c.treasury);
        bytes memory rendererInit = vm.getCode(c.rendererArtifact);
        (uint256[2][4] memory points, uint16[4] memory shares) = _canaryArgs();

        vm.startBroadcast(c.deployer);
        d.canary = QuantumBoysCanary(payable(_create(_canaryInitcode(points, shares), "canary")));
        uint256 g = gasleft();
        d.registry = new VerifierRegistry(algs, vs, kats);
        _txFits("registry deploy", g - gasleft(), abi.encodePacked(type(VerifierRegistry).creationCode, abi.encode(algs, vs, kats)), true);
        d.factory = new SealFactory(d.registry);
        require(address(d.factory) == predFactory, "factory not at the predicted address: nonce moved, re-sign");
        address gov = predGov;
        if (!d.factory.isSeal(gov)) {
            // anyone may front-run this with the same signature; that yields the same Seal
            g = gasleft();
            gov = d.factory.createSeal(c.govPk, c.govBackupAlg, c.govBackupKeyHash, c.govSig);
            _txFits("createSeal (governor)", g - gasleft(), abi.encodeCall(SealFactory.createSeal, (c.govPk, c.govBackupAlg, c.govBackupKeyHash, c.govSig)), false);
        }
        d.governor = Seal(payable(gov));
        d.registry.setGovernor(gov);
        d.renderer = IQuantumBoysRenderer(_create(rendererInit, "renderer"));
        d.boys = new QuantumBoys(d.factory, address(d.canary), d.renderer, c.treasury, c.mintStart);
        vm.stopBroadcast();

        require(d.factory.implementation() == predImpl, "implementation not where predicted");
        _assertAll();
        _assertEndToEnd();
        _report();
    }

    /// Re-runs every assertion against an existing deployment (read-only). Addresses from env:
    /// QB_BOYS, QB_GOVERNOR (everything else is read from the contracts and cross-checked).
    function verifyDeployment() external {
        verifyDeployment(QuantumBoys(vm.envAddress("QB_BOYS")), vm.envAddress("QB_GOVERNOR"));
    }

    function verifyDeployment(QuantumBoys boys, address governor) public {
        _load(false);
        d.boys = boys;
        d.factory = d.boys.sealFactory();
        d.registry = d.factory.registry();
        d.canary = QuantumBoysCanary(payable(d.boys.canary()));
        d.renderer = d.boys.renderer();
        d.governor = Seal(payable(governor));
        if (c.dryRun) {
            c.falcon = d.registry.verifierOf(FALCON);
            c.backup = d.registry.verifierOf(c.backupAlg);
            c.falconCodehash = c.falcon.codehash;
            c.backupCodehash = c.backup.codehash;
            c.falconKat = d.registry.knownAnswer(FALCON);
            c.backupKat = d.registry.knownAnswer(c.backupAlg);
            c.treasury = d.boys.treasury();
            c.mintStart = d.boys.mintStart();
            c.deployer = d.registry.deployer();
            c.rendererCodehash = keccak256(vm.getDeployedCode(c.rendererArtifact));
        }
        _assertAll();
        _assertEndToEnd();
        _report();
    }

    function deployed() external view returns (Deployed memory) {
        return d;
    }

    /// Tests only (env vars are process-global and race across parallel tests).
    function setDryRunGas(uint256 falconGas, uint256 backupGas) external {
        (dryGasSet, dryFalconGas, dryBackupGas) = (true, falconGas, backupGas);
    }

    bool internal dryGasSet;
    uint256 internal dryFalconGas;
    uint256 internal dryBackupGas;

    // ================================================================ config

    function _load(bool deployMocks) internal {
        c.dryRun = vm.envOr("DRY_RUN", false);
        c.deployer = vm.envOr("DEPLOYER", msg.sender);
        c.gasMultiplierPct = vm.envOr("GAS_ESTIMATE_MULTIPLIER", uint256(130));
        c.rendererArtifact = vm.envOr("RENDERER_ARTIFACT", string("QuantumBoysRenderer.sol:QuantumBoysRenderer"));
        c.backupAlg = uint8(vm.envOr("BACKUP_ALG", uint256(2)));
        if (c.dryRun) {
            require(block.chainid == 31337, "DRY_RUN (mock verifiers) is only allowed on a local anvil chain");
            notAsserted.push("DRY RUN: verifiers are MockPQVerifier (forgeable). Never use on a real chain.");
            c.backupAlg = 2;
            c.govBackupAlg = 2;
            c.govPk = bytes("dry-run governor falcon public key");
            c.govBackupKeyHash = keccak256("dry-run governor slh-dsa backup key");
            if (!deployMocks) return;
            vm.startBroadcast(c.deployer);
            uint256 fg = dryGasSet ? dryFalconGas : vm.envOr("DRY_RUN_FALCON_GAS", uint256(0));
            uint256 bg = dryGasSet ? dryBackupGas : vm.envOr("DRY_RUN_BACKUP_GAS", uint256(0));
            DryRunVerifier f = new DryRunVerifier("falcon", fg);
            DryRunVerifier s = new DryRunVerifier("slh-dsa", bg);
            c.treasury = payable(address(new DryRunTreasury()));
            vm.stopBroadcast();
            (c.falcon, c.backup) = (address(f), address(s));
            (c.falconCodehash, c.backupCodehash) = (address(f).codehash, address(s).codehash);
            c.falconKat = _mockKat(f);
            c.backupKat = _mockKat(s);
            c.mintStart = vm.getBlockTimestamp() + 1 days;
            c.rendererCodehash = keccak256(vm.getDeployedCode(c.rendererArtifact));
            return;
        }
        require(block.chainid == vm.envUint("EXPECTED_CHAIN_ID"), "wrong chain");
        c.treasury = payable(vm.envAddress("TREASURY"));
        c.mintStart = vm.envUint("MINT_START");
        c.falcon = vm.envAddress("FALCON_VERIFIER");
        c.falconCodehash = vm.envBytes32("FALCON_CODEHASH");
        c.falconKat = _readKat(vm.envString("FALCON_KAT_FILE"));
        c.backup = vm.envAddress("BACKUP_VERIFIER");
        c.backupCodehash = vm.envBytes32("BACKUP_CODEHASH");
        c.backupKat = _readKat(vm.envString("BACKUP_KAT_FILE"));
        c.govPk = vm.parseBytes(vm.readFile(vm.envString("GOV_FALCON_PK_FILE")));
        c.govBackupAlg = uint8(vm.envUint("GOV_BACKUP_ALG"));
        c.govBackupKeyHash = vm.envBytes32("GOV_BACKUP_KEYHASH");
        string memory sigFile = vm.envOr("GOV_POSSESSION_SIG_FILE", string(""));
        if (bytes(sigFile).length != 0) c.govSig = vm.parseBytes(vm.readFile(sigFile));
        c.rendererCodehash = vm.envBytes32("RENDERER_CODEHASH"); // runtime codehash the acceptance harness passed
        // A mock can never be the launch verifier.
        require(!_isMock(c.falcon) && !_isMock(c.backup), "mock verifier on a real chain");
    }

    /// The test mock answers sign(bytes,bytes); no real verifier adapter does.
    function _isMock(address v) internal view returns (bool) {
        (bool ok,) = v.staticcall(abi.encodeCall(MockPQVerifier.sign, (bytes("pk"), bytes("m"))));
        return ok;
    }

    function _mockKat(DryRunVerifier v) internal view returns (VerifierRegistry.KnownAnswer memory k) {
        k.publicKey = bytes("known-answer public key");
        k.message = bytes("known-answer message");
        k.signature = v.sign(k.publicKey, k.message);
    }

    function _readKat(string memory file) internal view returns (VerifierRegistry.KnownAnswer memory k) {
        string memory j = vm.readFile(file);
        k.publicKey = vm.parseJsonBytes(j, ".publicKey");
        k.message = vm.parseJsonBytes(j, ".message");
        k.signature = vm.parseJsonBytes(j, ".signature");
        // The file must also carry the keccak of the NIST vector it was cut from, so a reviewer can
        // check it against the published .rsp file (the script cannot fetch NIST).
        require(vm.parseJsonBytes32(j, ".keccak") == keccak256(abi.encode(k.publicKey, k.message, k.signature)), "KAT hash");
    }

    // ================================================================ preflight (before anything is sent)

    function _preflight() internal view {
        require(c.treasury != address(0) && c.mintStart > vm.getBlockTimestamp(), "treasury / mintStart");
        require(c.mintStart < vm.getBlockTimestamp() + 365 days, "mintStart more than a year out (ms instead of s?)");
        require(c.falcon.code.length != 0 && c.backup.code.length != 0, "verifier has no code");
        require(c.falcon.codehash == c.falconCodehash, "Falcon verifier code is not the audited build");
        require(c.backup.codehash == c.backupCodehash, "backup verifier code is not the audited build");
        require(!_isDelegated(c.falcon.code) && !_isDelegated(c.backup.code), "verifier is a 7702 EOA");
        require(c.backupAlg != FALCON && c.govBackupAlg == c.backupAlg, "governor backup must use the registered backup alg");
        require(c.govBackupKeyHash != 0 && c.govPk.length != 0, "governor keys");
        require(keccak256(vm.getDeployedCode(c.rendererArtifact)) == c.rendererCodehash, "renderer is not the accepted build");
        require(vm.getDeployedCode(c.rendererArtifact).length <= EIP170, "renderer over EIP-170");
    }

    /// Canary points: re-derived here from LABEL (independently of rung_keys.json), then
    /// cross-checked against rung_keys.json.
    function _canaryArgs() internal view returns (uint256[2][4] memory points, uint16[4] memory shares) {
        shares = [uint16(4000), 3500, 2000, 500];
        string memory json = vm.readFile("../canary/rung_keys.json");
        require(keccak256(bytes(vm.parseJsonString(json, ".label"))) == keccak256(bytes(LABEL)), "rung_keys.json label");
        for (uint256 i; i < 4; ++i) {
            string memory b = string.concat(".rungs[", vm.toString(i), "]");
            uint256 x = vm.parseJsonUint(json, string.concat(b, ".x"));
            uint256 y = vm.parseJsonUint(json, string.concat(b, ".y"));
            (uint256 nx, uint256 ctr) = _numsX(i + 1);
            require(x == nx, "rung x is not the NUMS point of LABEL");
            require(ctr == vm.parseJsonUint(json, string.concat(b, ".counter")), "rung counter");
            _requireEvenRoot(i + 1, x, y);
            points[i] = [x, y];
        }
        address r4 = address(uint160(uint256(keccak256(abi.encodePacked(points[3][0], points[3][1])))));
        require(r4 == vm.parseJsonAddress(json, ".rungs[3].ethereum_address"), "rung 4 address");
    }

    function _assertKatGas(uint8[] memory algs, address[] memory vs, VerifierRegistry.KnownAnswer[] memory kats) internal {
        uint256 snap = vm.snapshotState();
        vm.prank(c.deployer);
        uint256 g = gasleft();
        new VerifierRegistry(algs, vs, kats);
        uint256 exec = g - gasleft();
        vm.revertToState(snap);
        _txFits("registry deploy (KATs)", exec, abi.encodePacked(type(VerifierRegistry).creationCode, abi.encode(algs, vs, kats)), true);

        // What later governance needs to fit in one transaction, from measured verify costs:
        uint256 vf = _verifyGas(c.falcon, c.falconKat);
        uint256 vb = _verifyGas(c.backup, c.backupKat);
        console2.log("measured verify gas: Falcon", vf, "backup", vb);
        uint256 execOverhead = 400_000; // Seal.execute + registry.propose bookkeeping, measured ~150k with mocks
        _fits("governor replaces Falcon (execute + 3 KAT verifies)", execOverhead + vf + 3 * vf);
        _fits("governor replaces backup verifier", execOverhead + vf + 3 * vb);
        _fits("activate (3 KAT verifies)", 200_000 + 3 * (vf > vb ? vf : vb));
        _fits("createSeal (1 Falcon verify)", 300_000 + vf);
        _fits("startRecovery (1 backup verify)", 200_000 + vb);
    }

    function _verifyGas(address v, VerifierRegistry.KnownAnswer memory k) internal view returns (uint256 used) {
        uint256 g = gasleft();
        bool ok = IPQVerifier(v).verify(k.publicKey, k.message, k.signature);
        used = g - gasleft();
        require(ok, "verifier rejects its own KAT");
    }

    function _assertTreasuryAcceptsEth(address payable t) internal {
        require(t.code.length != 0 || c.dryRun || vm.envOr("ALLOW_EOA_TREASURY", false), "treasury is an EOA (ECDSA)");
        if (_isDelegated(t.code)) notAsserted.push("treasury is a 7702-delegated EOA: its code can change after this probe");
        uint256 snap = vm.snapshotState();
        address probe = makeAddr("probe: stands in for the QuantumBoys contract");
        vm.deal(probe, 10 ether);
        vm.prank(probe);
        (bool ok,) = t.call{value: 6.68 ether}("");
        require(ok, "treasury refuses ETH: every withdraw() would revert");
        vm.revertToState(snap);
    }

    // ================================================================ post-deploy assertions

    function _assertAll() internal {
        // ---- code at every address, none of it a 7702 delegation designator
        address[8] memory all = [
            address(d.canary), address(d.registry), address(d.factory), d.factory.implementation(),
            address(d.governor), address(d.renderer), address(d.boys), c.falcon
        ];
        for (uint256 i; i < all.length; ++i) {
            require(all[i].code.length != 0, "missing code");
            require(!_isDelegated(all[i].code), "7702 designator where a contract should be");
        }
        require(c.backup.code.length != 0, "backup verifier code");

        // ---- every contract is byte-for-byte the audited build (immutables masked)
        _sameCode(address(d.boys), "out/QuantumBoys.sol/QuantumBoys.json");
        _sameCode(address(d.registry), "out/VerifierRegistry.sol/VerifierRegistry.json");
        _sameCode(address(d.factory), "out/SealFactory.sol/SealFactory.json");
        _sameCode(d.factory.implementation(), "out/Seal.sol/Seal.json");
        _sameCode(address(d.canary), "../canary/out/QuantumBoysCanary.sol/QuantumBoysCanary.json");
        require(address(d.renderer).codehash == c.rendererCodehash, "renderer code");
        require(address(d.renderer).code.length <= EIP170, "renderer size");

        // ---- canary: points are NUMS(LABEL), shares as published, nothing fallen, nothing held
        for (uint256 r = 1; r <= 4; ++r) {
            QuantumBoysCanary.Rung memory info = d.canary.rungInfo(r);
            (uint256 nx,) = _numsX(r);
            require(info.x == nx, "canary rung x != NUMS(LABEL)");
            _requireEvenRoot(r, info.x, info.y);
            require(info.shareBps != 0, "zero-share rung would strand its slice");
            require(!info.fallen && info.bounty == 0 && info.claimant == address(0), "canary not fresh");
            (, uint256 p,,,, uint256 n) = d.canary.curve(r);
            (uint256 ep, uint256 en) = _pn(r);
            require(p == ep && n == en, "curve constants");
        }
        {
            QuantumBoysCanary.Rung memory r4 = d.canary.rungInfo(4);
            require(d.canary.rung4Address() == address(uint160(uint256(keccak256(abi.encodePacked(r4.x, r4.y))))), "rung4Address");
        }
        require(d.canary.fallenMask() == 0, "a rung already fell");
        require(
            d.canary.rungInfo(1).shareBps == 4000 && d.canary.rungInfo(2).shareBps == 3500
                && d.canary.rungInfo(3).shareBps == 2000 && d.canary.rungInfo(4).shareBps == 500,
            "shares differ from the README table"
        );

        // ---- registry: verifiers, KATs, no pending change, deployer = our EOA, governor set
        require(d.registry.deployer() == c.deployer, "registry deployer is not the deployer EOA (CREATE2 proxy?)");
        require(d.registry.verifierOf(FALCON) == c.falcon && d.registry.verifierOf(c.backupAlg) == c.backup, "verifiers");
        require(c.falcon.codehash == c.falconCodehash && c.backup.codehash == c.backupCodehash, "verifier codehash");
        require(_katHash(d.registry.knownAnswer(FALCON)) == _katHash(c.falconKat), "Falcon KAT");
        require(_katHash(d.registry.knownAnswer(c.backupAlg)) == _katHash(c.backupKat), "backup KAT");
        for (uint256 alg; alg < 256; ++alg) {
            (address next,) = d.registry.pending(uint8(alg));
            require(next == address(0), "a verifier change is already pending");
            if (alg != FALCON && alg != c.backupAlg) require(d.registry.verifierOf(uint8(alg)) == address(0), "extra alg");
        }

        // ---- governor: a real factory Seal, not an EOA / 7702 account / other contract
        address gov = d.registry.governor();
        require(gov == address(d.governor), "governor is not the Seal we created");
        require(d.factory.isSeal(gov), "governor is not a factory Seal");
        require(
            keccak256(gov.code) == keccak256(_eip1167(d.factory.implementation())), "governor code is not a Seal clone"
        );
        require(address(d.governor.registry()) == address(d.registry) && d.governor.factory() == address(d.factory), "governor wiring");
        require(d.governor.keyHash() == keccak256(c.govPk), "governor Falcon key");
        require(d.governor.backupAlg() == c.govBackupAlg && d.governor.backupKeyHash() == c.govBackupKeyHash, "governor backup");
        require(d.registry.verifierOf(d.governor.backupAlg()) != address(0), "governor backup alg has no verifier");
        require(d.governor.nonce() == 0 && d.governor.pendingKeyHash() == 0, "governor already used");

        // ---- factory / implementation wiring
        require(address(d.factory.registry()) == address(d.registry), "factory registry");
        require(Seal(payable(d.factory.implementation())).keyHash() == bytes32(uint256(1)), "implementation usable");
        require(Seal(payable(d.factory.implementation())).factory() == address(d.factory), "implementation factory");

        // ---- QuantumBoys wiring and fresh state
        require(address(d.boys.sealFactory()) == address(d.factory) && d.boys.canary() == address(d.canary), "boys wiring");
        require(address(d.boys.renderer()) == address(d.renderer) && d.boys.treasury() == c.treasury, "boys wiring");
        require(d.boys.mintStart() == c.mintStart, "mintStart");
        require(d.boys.totalMinted() == 0 && d.boys.canaryOwed() == 0 && address(d.boys).balance == 0, "boys fresh");
        require(c.treasury != address(d.canary) && c.treasury != address(d.boys) && c.treasury != address(d.governor), "treasury");
    }

    /// In a throwaway snapshot: mint, seal, withdraw, render. Proves the money path and the art
    /// work with the real addresses before anything is announced.
    function _assertEndToEnd() internal {
        uint256 snap = vm.snapshotState();
        address minter = makeAddr("e2e minter");
        vm.deal(minter, 1 ether);
        if (vm.getBlockTimestamp() < c.mintStart) vm.warp(c.mintStart);
        uint256 t0 = c.treasury.balance;
        uint256 k0 = address(d.canary).balance;
        vm.prank(minter);
        d.boys.mint{value: 0.03 ether}(minter, 2);
        vm.prank(minter);
        d.boys.transferFrom(minter, address(d.governor), 2);
        require(!d.boys.isSealed(1) && d.boys.isSealed(2), "sealing");
        d.boys.withdraw();
        require(address(d.canary).balance - k0 == 2 * d.boys.CANARY_CUT(), "canary got its exact cut");
        require(c.treasury.balance - t0 == 0.03 ether - 2 * d.boys.CANARY_CUT(), "treasury got the rest");
        for (uint256 id = 1; id <= 2; ++id) {
            uint256 g = gasleft();
            d.boys.tokenURI(id);
            require(g - gasleft() < TX_GAS_CAP, "tokenURI over 2^24 gas");
        }
        vm.revertToState(snap);
    }

    // ================================================================ helpers

    function _create(bytes memory init, string memory what) internal returns (address a) {
        uint256 g = gasleft();
        assembly {
            a := create(0, add(init, 0x20), mload(init))
        }
        require(a != address(0), string.concat(what, " deploy failed"));
        _txFits(what, g - gasleft(), init, true);
    }

    function _canaryInitcode(uint256[2][4] memory points, uint16[4] memory shares) internal view returns (bytes memory) {
        // Deploy the canary project's own build (clean source path for Etherscan/Sourcify).
        string memory j = vm.readFile("../canary/out/QuantumBoysCanary.sol/QuantumBoysCanary.json");
        return abi.encodePacked(vm.parseJsonBytes(j, ".bytecode.object"), abi.encode(points, shares));
    }

    /// Execution gas + intrinsic gas (EIP-2028 calldata, EIP-3860 initcode, EIP-7623 floor),
    /// times forge's estimate multiplier, must fit EIP-7825.
    function _txFits(string memory what, uint256 execGas, bytes memory data, bool isCreate) internal {
        uint256 zeros;
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        uint256 nonzeros = data.length - zeros;
        uint256 intrinsic = 21_000 + zeros * 4 + nonzeros * 16;
        if (isCreate) intrinsic += 32_000 + 2 * ((data.length + 31) / 32);
        uint256 floor = 21_000 + 10 * (zeros + 4 * nonzeros);
        uint256 total = intrinsic + execGas > floor ? intrinsic + execGas : floor;
        uint256 limit = total * c.gasMultiplierPct / 100;
        console2.log(string.concat(what, ": tx gas ~"), total, "with forge multiplier", limit);
        require(total <= TX_GAS_CAP, string.concat(what, ": over the EIP-7825 2^24 cap"));
        require(
            limit <= TX_GAS_CAP,
            string.concat(what, ": fits 2^24 but not with forge's estimate multiplier; pass --gas-estimate-multiplier")
        );
    }

    function _fits(string memory what, uint256 gas_) internal pure {
        require(gas_ <= TX_GAS_CAP, string.concat(what, ": over the EIP-7825 2^24 cap"));
    }

    function _isDelegated(bytes memory code) internal pure returns (bool) {
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    function _eip1167(address impl) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3");
    }

    function _katHash(VerifierRegistry.KnownAnswer memory k) internal pure returns (bytes32) {
        return keccak256(abi.encode(k.publicKey, k.message, k.signature));
    }

    /// Runtime code equals the artifact's deployedBytecode, except at the immutable positions the
    /// artifact lists (their values are checked through the getters above). The CBOR tail pins
    /// the exact sources and compiler settings (IPFS hash of the metadata).
    function _sameCode(address a, string memory artifact) internal view {
        string memory j = vm.readFile(artifact);
        bytes memory want = vm.parseJsonBytes(j, ".deployedBytecode.object");
        bytes memory got = a.code;
        require(got.length == want.length, string.concat("code length differs from ", artifact));
        string[] memory keys = vm.parseJsonKeys(j, ".deployedBytecode.immutableReferences");
        for (uint256 i; i < keys.length; ++i) {
            string memory base = string.concat(".deployedBytecode.immutableReferences.", keys[i]);
            uint256 m;
            while (vm.keyExistsJson(j, string.concat(base, "[", vm.toString(m), "]"))) ++m;
            for (uint256 r; r < m; ++r) {
                string memory e = string.concat(base, "[", vm.toString(r), "]");
                uint256 st = vm.parseJsonUint(j, string.concat(e, ".start"));
                uint256 len = vm.parseJsonUint(j, string.concat(e, ".length"));
                for (uint256 b; b < len; ++b) {
                    want[st + b] = got[st + b];
                }
            }
        }
        require(keccak256(got) == keccak256(want), string.concat("code differs from ", artifact));
    }

    // ---- NUMS re-derivation (same method as canary/nums_ladder.py)

    function _curveName(uint256 r) internal pure returns (string memory) {
        return r == 1 ? "secp160k1" : r == 2 ? "secp192k1" : r == 3 ? "secp224k1" : "secp256k1";
    }

    function _pn(uint256 r) internal pure returns (uint256 p, uint256 n) {
        if (r == 1) return (0x00FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFAC73, 0x0100000000000000000001B8FA16DFAB9ACA16B6B3);
        if (r == 2) return (0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFEE37, 0xFFFFFFFFFFFFFFFFFFFFFFFE26F2FC170F69466A74DEFD8D);
        if (r == 3) {
            return (
                0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFE56D,
                0x010000000000000000000000000001DCE8D2EC6184CAF0A971769FB1F7
            );
        }
        return (
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        );
    }

    function _b(uint256 r) internal pure returns (uint256) {
        return r == 2 ? 3 : r == 3 ? 5 : 7;
    }

    /// First counter whose x = SHA-256(LABEL|name|counter) mod p has x^3 + b a square mod p.
    function _numsX(uint256 r) internal view returns (uint256 x, uint256 counter) {
        (uint256 p,) = _pn(r);
        for (counter = 0; counter < 64; ++counter) {
            x = uint256(sha256(abi.encodePacked(LABEL, "|", _curveName(r), "|", uint32(counter)))) % p;
            uint256 rhs = addmod(mulmod(mulmod(x, x, p), x, p), _b(r), p);
            if (rhs == 0 || _modexp(rhs, (p - 1) / 2, p) == 1) return (x, counter);
        }
        revert("no NUMS point in 64 tries");
    }

    /// y is the EVEN square root of x^3 + b, as nums_ladder.py picks it.
    function _requireEvenRoot(uint256 r, uint256 x, uint256 y) internal pure {
        (uint256 p,) = _pn(r);
        require(y < p && y % 2 == 0, "rung y is not the even root");
        require(mulmod(y, y, p) == addmod(mulmod(mulmod(x, x, p), x, p), _b(r), p), "rung point not on curve");
    }

    function _modexp(uint256 base, uint256 e, uint256 m) internal view returns (uint256 out) {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), 0x20)
            mstore(add(ptr, 0x40), 0x20)
            mstore(add(ptr, 0x60), base)
            mstore(add(ptr, 0x80), e)
            mstore(add(ptr, 0xa0), m)
            if iszero(staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)) { revert(0, 0) }
            out := mload(ptr)
        }
    }

    // ---- governor prediction

    function _predictGovernor(uint256 n0) internal view returns (address f, address impl, address gov, bytes32 digest) {
        // nonces: n0 canary, n0+1 registry, n0+2 factory
        f = vm.computeCreateAddress(c.deployer, n0 + 2);
        impl = vm.computeCreateAddress(f, 1);
        bytes32 kh = keccak256(c.govPk);
        gov = Clones.predictDeterministicAddress(impl, keccak256(abi.encode(kh, c.govBackupAlg, c.govBackupKeyHash)), f);
        digest = keccak256(abi.encode(CREATE_TAG, block.chainid, f, gov, kh, c.govBackupAlg, c.govBackupKeyHash));
    }

    function _report() internal view {
        console2.log("== deployed and asserted ==");
        console2.log("canary   ", address(d.canary));
        console2.log("registry ", address(d.registry));
        console2.log("factory  ", address(d.factory));
        console2.log("governor ", address(d.governor));
        console2.log("renderer ", address(d.renderer));
        console2.log("boys     ", address(d.boys));
        console2.log("treasury ", c.treasury);
        console2.log("== NOT assertable on-chain (check by hand, see report) ==");
        for (uint256 i; i < notAsserted.length; ++i) {
            console2.log(notAsserted[i]);
        }
        console2.log("- Falcon/backup verifier codehash and KAT are compared with values from the config; that they");
        console2.log("  are the audited ZKNox adapter and genuine NIST vectors is an off-chain fact.");
        console2.log("- The canary label is not stored on-chain; points were re-derived here from LABEL.");
        console2.log("- Who holds the governor Falcon key and backup key; the backup key was never proven.");
        console2.log("- That the treasury keeps accepting ETH later (it was probed once, now).");
        console2.log("- That no other chain hosts different code at these addresses (same deployer nonces).");
    }
}
