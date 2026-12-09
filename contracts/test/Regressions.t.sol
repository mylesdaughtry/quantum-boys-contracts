// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {console} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {FalconVerifier} from "../src/verifiers/FalconVerifier.sol";
import {MockPQVerifier, AlwaysTrueVerifier} from "./mocks/MockPQVerifier.sol";

/// A verifier that rejects every signature: the "broken update" case.
contract RejectAllVerifier {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// Mints and immediately looks for what decides its art, the way a trait-grinding contract would.
contract TraitPeeker {
    bytes32 public seen;

    function mintAndPeek(QuantumBoys boys) external payable {
        boys.mint{value: msg.value}(address(this), 1);
        seen = boys.revealSeed();
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }
}

/// Each test replays an attack from audit/FINDINGS.md against the fixed code. The proof files in
/// audit/pocs/ still show the attacks working against the v1 draft kept in audit/v1-draft/.
contract RegressionsTest is Base {
    uint256 constant TX_GAS_CAP = 16_777_216; // EIP-7825

    /// FINDINGS #2 (governor-backdoor-verifier-passes-kat): now anyone can list a verifier, and one
    /// that accepts anything still can't move a single Seal onto it.
    function test_anyoneCanListABackdoor_itMovesNobody() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        AlwaysTrueVerifier backdoor = new AlwaysTrueVerifier();
        vm.prank(makeAddr("attacker"));
        registry.list(address(backdoor), FALCON);
        vm.warp(vm.getBlockTimestamp() + 365 days);
        assertTrue(registry.isTrusted(address(backdoor)));
        assertEq(_mainVerifier(seal), address(falcon), "the Seal is still on its own verifier");

        // forging through the backdoor needs the Seal to point at it, which needs alice's key
        address thief = makeAddr("thief");
        Seal.Key memory k = _key(address(backdoor), bytes("thief key"));
        Seal.Call[] memory calls = _call(address(seal), 0, abi.encodeCall(Seal.setMain, (k, bytes("thief key"), hex"00")));
        Seal.Terms memory terms = _terms(0);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, terms, alicePk, hex"00");
        calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), thief, 1)));
        vm.expectRevert(Seal.BadSignature.selector);
        seal.queue(calls, terms, alicePk, hex"00");
        assertEq(boys.ownerOf(1), address(seal));
    }

    /// FINDINGS #3 (bad-falcon-verifier-freezes-everything): a verifier that rejects every real
    /// signature can't trap a holder; the backup key moves the Seal to a working verifier.
    function test_verifierThatRejectsEverything_holderGetsOut() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        RejectAllVerifier broken = new RejectAllVerifier();
        _listAndWait(address(broken), FALCON);
        Seal.Key memory main = _key(address(broken), bytes("carol key"));
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        // creating a Seal on it is refused (new Seals start on launch verifiers), so nobody lands there by mistake
        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.createSeal(main, bytes("carol key"), hex"00", backup, aliceBackupPk, hex"00", WAIT);

        // a Seal whose verifier turned out broken: freeze it, then recover
        _freeze(address(falcon));
        MockPQVerifier replacement = new MockPQVerifier("fixed falcon");
        _listAndWait(address(replacement), FALCON);
        Seal.Key memory none;
        Seal.Key memory nm = _key(address(replacement), alicePk);
        seal.startRecovery(nm, none, aliceBackupPk, _sign(address(slh), aliceBackupPk, seal.recoveryDigest(nm, none, 0)));
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(alicePk, _possession(seal, address(replacement), alicePk), "", "");
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1))));
        assertEq(boys.ownerOf(1), alice);
    }

    /// FINDINGS #5 and the gas-cliff finding: no step does more than one or two signature checks,
    /// so every step fits under the per-transaction gas cap with the real Falcon adapter. That
    /// includes a canary proof against it, whose canary key the real verifier takes as a
    /// well-formed key (the full check runs).
    function test_everyStepFitsUnderTheGasCap_withRealFalcon() public {
        FalconVerifier real = new FalconVerifier();
        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(real);
        vs[1] = address(slh);
        VerifierRegistry r = new VerifierRegistry(algs, vs);

        bytes memory fakeSig = new bytes(1064);
        r.commit(r.commitmentFor(address(real), 0, "m", fakeSig, address(this)));
        vm.roll(vm.getBlockNumber() + r.PROOF_DELAY());
        vm.startSnapshotGas("prove");
        try r.prove(address(real), 0, "m", fakeSig, address(this)) {} catch {}
        uint256 proveGas = vm.stopSnapshotGas();
        assertGt(proveGas, 3_000_000, "the full Falcon check ran on the canary key");
        assertLt(proveGas, TX_GAS_CAP / 3);
        assertTrue(r.isTrusted(address(real)), "and a junk signature proves nothing");

        SealFactory f = new SealFactory(r);
        bytes memory pk = new bytes(1024);
        Seal.Key memory main = Seal.Key(address(real), keccak256(pk));
        Seal.Key memory backup = _key(address(slh), aliceBackupPk);
        vm.startSnapshotGas("create");
        try f.createSeal(main, pk, fakeSig, backup, aliceBackupPk, hex"00", WAIT) {} catch {}
        uint256 createFalconPart = vm.stopSnapshotGas();
        assertGt(createFalconPart, 3_000_000, "the full Falcon check ran");
        assertLt(createFalconPart, TX_GAS_CAP / 3);
        console.log("canary proof attempt gas, real Falcon (full check, then refused)", proveGas);
        console.log("createSeal gas, real Falcon main check (full check, then refused)", createFalconPart);
    }

    /// FINDINGS #17 (traits-choosable-by-any-minter): a minting contract sees nothing to grind on.
    function test_traitsHiddenAtMintTime() public {
        vm.warp(boys.publicStart()); // the public sale
        TraitPeeker p = new TraitPeeker();
        vm.prank(alice, alice);
        p.mintAndPeek(boys);
        assertEq(p.seen(), bytes32(0));
    }

    /// FINDINGS #45 (seal-salt-keyhash-unpinned): every key field changes the Seal address.
    function test_sealAddress_dependsOnEveryKeyField() public {
        MockPQVerifier falcon2 = new MockPQVerifier("falcon 2");
        MockPQVerifier slh2 = new MockPQVerifier("slh 2");
        uint8[] memory algs = new uint8[](4);
        (algs[0], algs[1], algs[2], algs[3]) = (FALCON, SLH, FALCON, SLH);
        address[] memory vs = new address[](4);
        (vs[0], vs[1], vs[2], vs[3]) = (address(falcon), address(slh), address(falcon2), address(slh2));
        SealFactory f = new SealFactory(new VerifierRegistry(algs, vs));
        address a = f.sealAddress(_key(address(falcon), alicePk), _key(address(slh), aliceBackupPk));
        assertTrue(a != f.sealAddress(_key(address(falcon), bytes("x")), _key(address(slh), aliceBackupPk)));
        assertTrue(a != f.sealAddress(_key(address(falcon2), alicePk), _key(address(slh), aliceBackupPk)));
        assertTrue(a != f.sealAddress(_key(address(falcon), alicePk), _key(address(slh), bytes("y"))));
        assertTrue(a != f.sealAddress(_key(address(falcon), alicePk), _key(address(slh2), aliceBackupPk)));
    }

    /// FINDINGS #12 and #11: nobody holds a key over the registry, not even its deployer. Its
    /// deployer lists on the same terms as anyone (a 30-day wait, moves nobody), and can freeze
    /// nothing without a canary proof.
    function test_noDeployerPowers() public {
        address v = address(new AlwaysTrueVerifier());
        registry.list(v, FALCON);
        assertFalse(registry.isTrusted(v));
        assertEq(registry.entry(v).activeAt, vm.getBlockTimestamp() + 30 days);
        assertFalse(registry.entry(v).launch);
        bytes memory junk = hex"00";
        registry.commit(registry.commitmentFor(address(falcon), 0, "m", junk, address(this)));
        vm.roll(vm.getBlockNumber() + registry.PROOF_DELAY());
        vm.expectRevert(VerifierRegistry.NotBroken.selector);
        registry.prove(address(falcon), 0, "m", junk, address(this));
        assertTrue(registry.isTrusted(address(falcon)));
    }
}
