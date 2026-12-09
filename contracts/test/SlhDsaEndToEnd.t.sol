// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {console} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {PQVerify} from "../src/seal/PQVerify.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {SlhDsaVerifier} from "../src/verifiers/SlhDsaVerifier.sol";

/// The backup key for real: a full deployment whose SLH-DSA verifier is the real one, with keys
/// and signatures made by OpenSSL (test/data/slhdsa128s-e2e.json). The main keys stay on the mock
/// Falcon verifier; the real Falcon check is tested on its own (FalconVerifier.t.sol, ~3.99M gas).
///
/// The fixture is built by audit/slhdsa-bench/make_fixtures.py e2e. It runs this test once with
/// SLH_FIXTURE_RECORD=true, where the real verifier is mocked to say yes and the test prints each
/// digest it needs signed, then signs those digests with OpenSSL. Every other run uses the real
/// verifier and the real signatures, and fails loudly if a contract change has moved a digest.
contract SlhDsaEndToEndTest is Base {
    uint256 constant TX_GAS_CAP = 16_777_216;
    uint256 constant FALCON_CHECK = 4_000_000; // test/FalconVerifier.t.sol: 3,989,047 on a Seal message

    bool record;
    string fx;
    SlhDsaVerifier real;
    VerifierRegistry registry2;
    SealFactory factory2;
    QuantumBoys boys2;
    Seal treasury2;

    function setUp() public override {
        super.setUp();
        record = vm.envOr("SLH_FIXTURE_RECORD", false);
        fx = vm.readFile("test/data/slhdsa128s-e2e.json");
        real = new SlhDsaVerifier();
        if (record) {
            vm.mockCall(address(real), abi.encodeWithSelector(SlhDsaVerifier.verify.selector), abi.encode(true));
        }

        // A registry whose launch SLH-DSA verifier is the real one.
        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(falcon);
        vs[1] = address(real);
        registry2 = new VerifierRegistry(algs, vs);
        factory2 = new SealFactory(registry2);

        treasury2 = _createSeal("treasury falcon key", "treasury", "createTreasury");
        boys2 = new QuantumBoys(factory2, renderer, payable(address(treasury2)), artist, mintStart, mintEnd, allowlistRoot);
    }

    // ------------------------------------------------------------ fixture

    function _pk(string memory name) internal view returns (bytes memory pk) {
        pk = vm.parseJsonBytes(fx, string.concat(".keys.", name));
        assertEq(pk.length, 32);
    }

    /// The real SLH-DSA signature by key `keyName` over `digest`, from the fixture.
    function _slhSig(string memory name, string memory keyName, bytes32 digest) internal view returns (bytes memory) {
        if (record) {
            console.log(string.concat("SIGN|", name, "|", keyName, "|", vm.toString(digest)));
            return new bytes(7856);
        }
        string memory p = string.concat(".sigs.", name);
        assertEq(vm.parseJsonString(fx, string.concat(p, ".key")), keyName);
        assertEq(
            vm.parseJsonBytes32(fx, string.concat(p, ".digest")),
            digest,
            string.concat(name, ": the digest moved since the fixture was made. Run: python3 -I audit/slhdsa-bench/make_fixtures.py e2e")
        );
        return vm.parseJsonBytes(fx, string.concat(p, ".sig"));
    }

    function _createSeal(bytes memory falconPk, string memory backupName, string memory sigName) internal returns (Seal) {
        Seal.Key memory main = _key(address(falcon), falconPk);
        bytes memory backupPk = _pk(backupName);
        Seal.Key memory backup = _key(address(real), backupPk);
        bytes32 d = factory2.createDigest(main, backup, WAIT);
        return Seal(
            payable(
                factory2.createSeal(
                    main, falconPk, _sign(address(falcon), falconPk, d), backup, backupPk, _slhSig(sigName, backupName, d), WAIT
                )
            )
        );
    }

    function _gas(string memory label, uint256 used) internal view {
        if (!record) console.log(label, used);
    }

    // ------------------------------------------------------------ the life of a Seal

    /// A holder's Seal with a real SLH-DSA backup key: create it, receive a Boy, lose the main key,
    /// recover with the backup key onto new keys, survive a Falcon freeze (by canary proof) with both keys, and move
    /// the Boy out. Every SLH-DSA signature here is a real one, checked by the real verifier.
    function test_realBackupKey_lifeOfASeal() public {
        bytes memory alicePkReal = _pk("alice");
        Seal.Key memory main = _key(address(falcon), alicePk);
        Seal.Key memory backup = _key(address(real), alicePkReal);
        bytes32 d = factory2.createDigest(main, backup, WAIT);
        bytes memory mainSig = _sign(address(falcon), alicePk, d);
        bytes memory backupSig = _slhSig("createAlice", "alice", d);

        // a real signature by the right key, over another digest, is refused
        if (!record) {
            bytes memory wrong = _slhSig("createTreasury", "treasury", factory2.createDigest(
                _key(address(falcon), "treasury falcon key"), _key(address(real), _pk("treasury")), WAIT
            ));
            vm.expectRevert(SealFactory.BadSignature.selector);
            factory2.createSeal(main, alicePk, mainSig, backup, alicePkReal, wrong, WAIT);
            vm.expectRevert(SealFactory.BadKey.selector); // and another public key doesn't match the key hash
            factory2.createSeal(main, alicePk, mainSig, backup, _pk("treasury"), wrong, WAIT);
            vm.expectRevert(SealFactory.BadSignature.selector);
            factory2.createSeal(main, alicePk, mainSig, backup, alicePkReal, _flip(backupSig, 4000), WAIT);
        }

        vm.startSnapshotGas("createSeal, mock Falcon + real SLH-DSA");
        Seal seal = Seal(payable(factory2.createSeal(main, alicePk, mainSig, backup, alicePkReal, backupSig, WAIT)));
        uint256 createGas = vm.stopSnapshotGas();
        _gas("createSeal gas, mock Falcon + real SLH-DSA check", createGas);
        assertTrue(factory2.isSeal(address(seal)));

        // Boys minted straight into the Seal are sealed
        vm.warp(boys.publicStart()); // the public sale
        vm.prank(bob, bob);
        boys2.mint(address(seal), 2);
        assertTrue(boys2.isSealed(1));
        assertTrue(boys2.isSealed(2));

        // the main key is lost: the backup key asks to move to a new Falcon key and a new backup key
        bytes memory newMainPk = bytes("alice's new falcon key");
        bytes memory newBackupPk = _pk("aliceNew");
        Seal.Key memory newMain = _key(address(falcon), newMainPk);
        Seal.Key memory newBackup = _key(address(real), newBackupPk);
        bytes32 rd = seal.recoveryDigest(newMain, newBackup, seal.recoveryId());
        bytes memory recoverySig = _slhSig("startRecovery", "alice", rd);
        if (!record) {
            vm.expectRevert(Seal.BadSignature.selector); // the creation signature can't be reused
            seal.startRecovery(newMain, newBackup, alicePkReal, backupSig);
            vm.expectRevert(Seal.BadSignature.selector); // nor can another key's real signature
            seal.startRecovery(newMain, newBackup, newBackupPk, recoverySig);
        }
        vm.startSnapshotGas("startRecovery, real SLH-DSA");
        seal.startRecovery(newMain, newBackup, alicePkReal, recoverySig);
        uint256 startGas = vm.stopSnapshotGas();
        _gas("startRecovery gas, real SLH-DSA check", startGas);

        // seven days later, anyone finishes it with both new keys' proofs of possession
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory mainPop = _sign(address(falcon), newMainPk, seal.possessionDigest(newMain));
        bytes memory backupPop = _slhSig("possessionAliceNew", "aliceNew", seal.possessionDigest(newBackup));
        uint64 epochBefore = seal.epoch();
        vm.startSnapshotGas("finishRecovery, mock Falcon + real SLH-DSA");
        seal.finishRecovery(newMainPk, mainPop, newBackupPk, backupPop);
        uint256 finishGas = vm.stopSnapshotGas();
        _gas("finishRecovery gas, mock Falcon + real SLH-DSA check", finishGas);
        (address bv, bytes32 bh) = seal.backup();
        assertEq(bv, address(real));
        assertEq(bh, keccak256(newBackupPk));
        assertEq(seal.epoch(), epochBefore + 2, "main and backup both changed");

        // the old backup key is dead: its real signature over a fresh request is refused
        Seal.Key memory none;
        bytes32 rd2 = seal.recoveryDigest(newMain, none, seal.recoveryId());
        bytes memory staleSig = _slhSig("staleBackup", "alice", rd2);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(newMain, none, alicePkReal, staleSig);

        // A real SLH-DSA signature by a real key proves nothing against the real verifier: canary
        // keys are nobody's, so no honest signature verifies under one.
        uint256 proveGas;
        if (!record) {
            bytes memory signed = PQVerify.message(rd);
            registry2.commit(registry2.commitmentFor(address(real), 0, signed, recoverySig, bob));
            vm.roll(vm.getBlockNumber() + registry2.PROOF_DELAY());
            vm.startSnapshotGas("canary proof attempt, real SLH-DSA");
            try registry2.prove(address(real), 0, signed, recoverySig, bob) {
                revert("a real signature proved the real verifier broken");
            } catch (bytes memory err) {
                assertEq(err, abi.encodeWithSelector(VerifierRegistry.NotBroken.selector));
            }
            proveGas = vm.stopSnapshotGas();
            _gas("canary proof attempt gas (full real SLH-DSA check, refused)", proveGas);
            assertTrue(registry2.isTrusted(address(real)));
        }

        // Both keys together act at once, with the real SLH-DSA check (both verifiers trusted).
        Seal.Call[] memory calls = _call(address(boys2), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 1)));
        Seal.Terms memory terms = _terms(0);
        bytes32 bd = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory bothMain = _sign(address(falcon), newMainPk, bd);
        bytes memory bothBackup = _slhSig("bothMoveBoy", "aliceNew", bd);
        vm.prank(relayer);
        vm.startSnapshotGas("executeWithBoth, mock Falcon + real SLH-DSA");
        seal.executeWithBoth(calls, terms, newMainPk, bothMain, newBackupPk, bothBackup);
        uint256 bothGas = vm.stopSnapshotGas();
        _gas("executeWithBoth gas (move a Boy out), mock Falcon + real SLH-DSA check", bothGas);
        assertEq(boys2.ownerOf(1), bob);

        // the same signatures can't run it twice
        vm.expectRevert(Seal.BadSignature.selector);
        seal.executeWithBoth(calls, terms, newMainPk, bothMain, newBackupPk, bothBackup);

        // Someone proves the Falcon verifier broken: the mock lets anyone sign for a canary key, as
        // a broken verifier would. It is frozen for every Seal at once.
        bytes memory forged = falcon.sign(registry2.canaryKey(FALCON, 7), "any message at all");
        registry2.commit(registry2.commitmentFor(address(falcon), 7, "any message at all", forged, bob));
        vm.roll(vm.getBlockNumber() + registry2.PROOF_DELAY());
        registry2.prove(address(falcon), 7, "any message at all", forged, bob);
        assertFalse(registry2.isTrusted(address(falcon)), "Falcon is frozen");
        assertFalse(boys2.isSealed(2), "a Seal on a frozen verifier doesn't count as sealed");

        // the main key alone can't act any more...
        calls = _call(address(boys2), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 2)));
        bytes memory onlyMain = _sign(address(falcon), newMainPk, seal.executeDigest(calls, terms, seal.nonce()));
        vm.expectRevert(Seal.Untrusted.selector);
        seal.queue(calls, terms, newMainPk, onlyMain);
        // ...nor as one half of "both keys": anyone can forge a Falcon signature now, so the backup
        // key alone would count as both (audit run 3, QB-24). The way out is the backup key's
        // recovery onto a sound verifier (tested with mocks in Seal.t.sol).
        vm.expectRevert(Seal.Untrusted.selector);
        seal.executeWithBoth(calls, terms, newMainPk, bothMain, newBackupPk, bothBackup);
        assertEq(boys2.ownerOf(2), address(seal));

        if (record) return;
        // Each step plus a real Falcon check where it has one fits far under the per-transaction cap.
        assertLt(createGas + FALCON_CHECK, TX_GAS_CAP / 2);
        assertLt(startGas, TX_GAS_CAP / 4);
        assertLt(finishGas + FALCON_CHECK, TX_GAS_CAP / 2);
        assertLt(proveGas, TX_GAS_CAP / 4);
        assertGt(proveGas, 1_900_000, "a proof attempt runs the full SLH-DSA check");
        assertLt(bothGas + FALCON_CHECK, TX_GAS_CAP / 2);
        assertGt(startGas, 1_900_000, "the real SLH-DSA check ran");
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[i] ^= 0x01;
    }
}
