// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Seal} from "../src/seal/Seal.sol";
import {PQVerify} from "../src/seal/PQVerify.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";
import {ArtData} from "../script/ArtData.sol";

/// Shared setup:
///   - mock Falcon and SLH-DSA verifiers (a "signature" anyone can compute; see the mock), so
///     either can be "proved broken" with a signature on a canary key, as a broken one could
///   - the registry, with those two as launch verifiers (no council: freezes need a canary proof)
///   - a treasury Seal
///   - the renderer, on the stand-in art (test/data/art-standin, built by art/build_art.py)
abstract contract Base is Test {
    /// What a seller priced for when listing (QuantumBoys.list's `blind`), read before a prank or an
    /// expected revert so the read doesn't use them up.
    bool internal blindNow;

    string constant STAND_IN_ART = "test/data/art-standin/art.bin";

    uint8 constant FALCON = 1;
    uint8 constant SLH = 2;
    /// The wait test Seals pick for main-key orders: the shortest allowed, which the box tests count on.
    uint64 constant WAIT = 3 days;

    MockPQVerifier falcon;
    MockPQVerifier slh;
    VerifierRegistry registry;
    SealFactory factory;
    QuantumBoysRenderer renderer;
    QuantumBoys boys;
    Seal treasury;
    /// The artist's Seal: its address, from the artist's keys. Not made in setUp (the artist can
    /// make it later with _artistSeal()); fees wait at the address until then.
    address payable artist;
    bytes constant ARTIST_PK = "artist falcon key";
    bytes constant ARTIST_BACKUP_PK = "artist slh-dsa key";

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address relayer = makeAddr("relayer");

    bytes alicePk = bytes("alice falcon public key");
    bytes aliceBackupPk = bytes("alice slh-dsa backup public key");

    uint256 mintStart;
    uint256 mintEnd;
    /// The test allowlist: alice and bob (see _allowProof).
    bytes32 allowlistRoot;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        vm.roll(100);

        falcon = new MockPQVerifier("falcon");
        slh = new MockPQVerifier("slh-dsa");

        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(falcon);
        vs[1] = address(slh);
        registry = new VerifierRegistry(algs, vs);

        factory = new SealFactory(registry);
        renderer = _renderer(vm.readFileBinary(STAND_IN_ART), ArtData.CHUNK);

        treasury = _sealFor(bytes("treasury falcon key"), bytes("treasury slh-dsa key"));

        mintStart = vm.getBlockTimestamp() + 1 days;
        mintEnd = mintStart + 7 days;
        artist = payable(factory.sealAddress(_key(address(falcon), ARTIST_PK), _key(address(slh), ARTIST_BACKUP_PK)));
        allowlistRoot = _hashPair(_leaf(alice), _leaf(bob));
        boys = new QuantumBoys(factory, renderer, payable(address(treasury)), artist, mintStart, mintEnd, allowlistRoot);

        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    /// The art in data contracts of `size` bytes, and a renderer on them.
    function _renderer(bytes memory art, uint256 size) internal returns (QuantumBoysRenderer) {
        return new QuantumBoysRenderer(ArtData.store(art, size), art.length, size, keccak256(art));
    }

    // ------------------------------------------------------------ keys and signatures

    function _key(address verifier, bytes memory pk) internal pure returns (Seal.Key memory) {
        return Seal.Key(verifier, keccak256(pk));
    }

    function _sign(address verifier, bytes memory pk, bytes32 digest) internal view returns (bytes memory) {
        return MockPQVerifier(verifier).sign(pk, PQVerify.message(digest));
    }

    function _sealFor(bytes memory pk, bytes memory backupPk) internal returns (Seal) {
        return _sealFor(pk, backupPk, WAIT);
    }

    /// A Seal whose main-key orders wait `wait`.
    function _sealFor(bytes memory pk, bytes memory backupPk, uint64 wait) internal returns (Seal) {
        Seal.Key memory main = _key(address(falcon), pk);
        Seal.Key memory backup = _key(address(slh), backupPk);
        bytes32 d = factory.createDigest(main, backup, wait);
        return Seal(
            payable(
                factory.createSeal(
                    main, pk, _sign(address(falcon), pk, d), backup, backupPk, _sign(address(slh), backupPk, d), wait
                )
            )
        );
    }

    /// The artist makes their Seal, at the address the fees were already going to.
    function _artistSeal() internal returns (Seal s) {
        s = _sealFor(ARTIST_PK, ARTIST_BACKUP_PK);
        assertEq(address(s), artist);
    }

    function _aliceSeal() internal returns (Seal) {
        return _sealFor(alicePk, aliceBackupPk);
    }

    function _mainVerifier(Seal seal) internal view returns (address v) {
        (v,) = seal.main();
    }

    function _backupVerifier(Seal seal) internal view returns (address v) {
        (v,) = seal.backup();
    }

    // ------------------------------------------------------------ signed actions

    function _call(address target, uint256 value, bytes memory data) internal pure returns (Seal.Call[] memory c) {
        c = new Seal.Call[](1);
        c[0] = Seal.Call(target, value, data);
    }

    /// Deadline: the box's delay plus an hour, so a queued order can still run.
    function _terms(uint256 fee) internal view returns (Seal.Terms memory) {
        return Seal.Terms(vm.getBlockTimestamp() + 3 days + 1 hours, fee, address(0), 0);
    }

    function _signExec(Seal seal, bytes memory pk, Seal.Call[] memory calls, Seal.Terms memory terms)
        internal
        view
        returns (bytes memory)
    {
        return _sign(_mainVerifier(seal), pk, seal.executeDigest(calls, terms, seal.nonce()));
    }

    /// A main-key order, queued by the relayer.
    struct Queued {
        bytes32 id;
        Seal.Call[] calls;
        Seal.Terms terms;
        uint256 nonce;
    }

    /// Main-key-signs `calls` for `seal` and puts them in the box (submitted by the relayer).
    function _queue(Seal seal, bytes memory pk, Seal.Call[] memory calls, uint256 fee)
        internal
        returns (Queued memory q)
    {
        q.calls = calls;
        q.terms = _terms(fee);
        q.nonce = seal.nonce();
        bytes memory sig = _signExec(seal, pk, calls, q.terms);
        vm.prank(relayer);
        q.id = seal.queue(calls, q.terms, pk, sig);
    }

    function _queue(Seal seal, bytes memory pk, Seal.Call[] memory calls) internal returns (Queued memory) {
        return _queue(seal, pk, calls, 0);
    }

    function _run(Seal seal, Queued memory q) internal returns (bytes[] memory) {
        return seal.run(q.calls, q.terms, q.nonce);
    }

    /// Main-key-signs `calls`, queues them, waits out the box's delay and runs them.
    function _exec(Seal seal, bytes memory pk, Seal.Call[] memory calls, uint256 fee) internal returns (bytes[] memory) {
        Queued memory q = _queue(seal, pk, calls, fee);
        vm.warp(vm.getBlockTimestamp() + seal.orderDelay());
        return _run(seal, q);
    }

    function _exec(Seal seal, bytes memory pk, Seal.Call[] memory calls) internal returns (bytes[] memory) {
        return _exec(seal, pk, calls, 0);
    }

    function _execBoth(Seal seal, bytes memory pk, bytes memory backupPk, Seal.Call[] memory calls)
        internal
        returns (bytes[] memory)
    {
        Seal.Terms memory terms = _terms(0);
        bytes32 d = seal.executeWithBothDigest(calls, terms, seal.bothNonce());
        bytes memory sig = _sign(_mainVerifier(seal), pk, d);
        bytes memory backupSig = _sign(_backupVerifier(seal), backupPk, d);
        vm.prank(relayer);
        return seal.executeWithBoth(calls, terms, pk, sig, backupPk, backupSig);
    }

    function _possession(Seal seal, address verifier, bytes memory pk) internal view returns (bytes memory) {
        return _sign(verifier, pk, seal.possessionDigest(_key(verifier, pk)));
    }

    /// The backup key `backupPk` (on the Seal's SLH-DSA verifier) replaces the main key with `newPk`
    /// on `verifier`, the slow way: request, RECOVERY_DELAY, finish.
    function _recoverOnto(Seal seal, bytes memory backupPk, address verifier, bytes memory newPk) internal {
        Seal.Key memory nm = _key(verifier, newPk);
        Seal.Key memory none;
        bytes memory sig = _sign(_backupVerifier(seal), backupPk, seal.recoveryDigest(nm, none, seal.recoveryId()));
        seal.startRecovery(nm, none, backupPk, sig);
        vm.warp(vm.getBlockTimestamp() + seal.RECOVERY_DELAY());
        seal.finishRecovery(newPk, _possession(seal, verifier, newPk), "", "");
    }

    // ------------------------------------------------------------ registry: listing and canary proofs

    bytes constant CANARY_MESSAGE = "forged on a canary key";

    /// A signature `verifier` accepts under canary key `index`: only a broken verifier accepts one.
    /// The mock lets anyone sign for any key (as a broken verifier would); a verifier without a
    /// sign function gets junk, which only an accept-everything verifier takes.
    function _canarySig(address verifier, uint256 index, bytes memory message) internal view returns (bytes memory) {
        bytes memory pk = registry.canaryKey(registry.algOf(verifier), index);
        try MockPQVerifier(verifier).sign(pk, message) returns (bytes memory s) {
            return s;
        } catch {
            return hex"00";
        }
    }

    /// Proves `verifier` broken (commit, next block, prove), for `claimant`.
    function _proveBroken(address verifier, address claimant) internal {
        bytes memory sig = _canarySig(verifier, 0, CANARY_MESSAGE);
        registry.commit(registry.commitmentFor(verifier, 0, CANARY_MESSAGE, sig, claimant));
        vm.roll(vm.getBlockNumber() + registry.PROOF_DELAY());
        registry.prove(verifier, 0, CANARY_MESSAGE, sig, claimant);
    }

    /// Freezes `verifier`: someone proves it broken.
    function _freeze(address verifier) internal {
        _proveBroken(verifier, makeAddr("canary prover"));
    }

    /// Anyone lists `verifier`; then the 30-day wait.
    function _listAndWait(address verifier, uint8 alg) internal {
        registry.list(verifier, alg);
        vm.warp(vm.getBlockTimestamp() + registry.TIMELOCK());
    }

    // ------------------------------------------------------------ sale

    function _mint(address to, uint256 quantity) internal {
        _mintFrom(alice, to, quantity);
    }

    /// An allowlist leaf, as QuantumBoys checks it (the OpenZeppelin standard: hashed twice).
    function _leaf(address wallet) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(wallet))));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// The Merkle proof for alice or bob on the test allowlist.
    function _allowProof(address wallet) internal view returns (bytes32[] memory proof) {
        proof = new bytes32[](1);
        proof[0] = wallet == alice ? _leaf(bob) : _leaf(alice);
    }

    /// Public-sale mint: moves time to the public sale first if it hasn't opened yet.
    function _mintFrom(address wallet, address to, uint256 quantity) internal {
        if (vm.getBlockTimestamp() < boys.publicStart()) vm.warp(boys.publicStart());
        uint256 cost = boys.PRICE() * quantity;
        if (wallet.balance < cost) vm.deal(wallet, cost);
        vm.prank(wallet, wallet);
        boys.mint{value: cost}(to, quantity);
    }

    function _sellOut() internal {
        uint256 i;
        while (boys.totalMinted() < boys.MAX_SUPPLY()) {
            address wallet = address(uint160(0xB0B0_0000 + i++));
            uint256 left = boys.MAX_SUPPLY() - boys.totalMinted();
            uint256 cap = boys.MAX_PER_WALLET();
            _mintFrom(wallet, wallet, left > cap ? cap : left);
        }
    }

    function _reveal() internal {
        boys.startReveal();
        uint256 b = boys.revealBlock();
        vm.roll(b + 1);
        vm.setBlockhash(b, keccak256(abi.encode("reveal block", b)));
        boys.reveal();
    }
}
