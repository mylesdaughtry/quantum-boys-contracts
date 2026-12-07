// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Test} from "forge-std/Test.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";
import {Vectors} from "canary-test/Vectors.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {QuantumBoysRenderer} from "../src/QuantumBoysRenderer.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";

/// Shared setup. The real canary is used, built on test points whose private keys are known
/// (from the canary's OpenSSL vectors), so tests can make rungs fall.
abstract contract Base is Test {
    uint8 constant FALCON = 1;
    uint8 constant SLH = 2;
    uint8 constant MLDSA = 3;

    MockPQVerifier falcon;
    MockPQVerifier slh;
    VerifierRegistry registry;
    SealFactory factory;
    QuantumBoysRenderer renderer;
    QuantumBoysCanary canary;
    QuantumBoys boys;

    address payable treasury = payable(makeAddr("treasury"));
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address relayer = makeAddr("relayer");

    bytes alicePk = bytes("alice falcon public key");
    bytes aliceBackupPk = bytes("alice slh-dsa backup public key");

    uint256 mintStart;
    uint256[5] canaryKey; // canaryKey[rung] = private key behind that test rung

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
        VerifierRegistry.KnownAnswer[] memory kats = new VerifierRegistry.KnownAnswer[](2);
        kats[0] = _kat(falcon);
        kats[1] = _kat(slh);
        registry = new VerifierRegistry(algs, vs, kats);

        factory = new SealFactory(registry);
        renderer = new QuantumBoysRenderer();

        uint256[2][4] memory points;
        Vectors.Vector[] memory v = Vectors.all();
        for (uint256 i; i < v.length; ++i) {
            if (canaryKey[v[i].rung] == 0) {
                canaryKey[v[i].rung] = v[i].key;
                points[v[i].rung - 1] = [v[i].x, v[i].y];
            }
        }
        canary = new QuantumBoysCanary(points, [uint16(4000), 3500, 2000, 500]);

        mintStart = vm.getBlockTimestamp() + 1 days;
        boys = new QuantumBoys(factory, address(canary), renderer, treasury, mintStart);

        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    // ------------------------------------------------------------ helpers

    function _kat(MockPQVerifier v) internal view returns (VerifierRegistry.KnownAnswer memory k) {
        k.publicKey = bytes("known-answer public key");
        k.message = bytes("known-answer message");
        k.signature = v.sign(k.publicKey, k.message);
    }

    function _sealFor(bytes memory pk, bytes memory backupPk) internal returns (Seal) {
        bytes32 digest = factory.createDigest(keccak256(pk), SLH, keccak256(backupPk));
        bytes memory sig = falcon.sign(pk, abi.encodePacked(digest));
        return Seal(payable(factory.createSeal(pk, SLH, keccak256(backupPk), sig)));
    }

    function _aliceSeal() internal returns (Seal) {
        return _sealFor(alicePk, aliceBackupPk);
    }

    function _call(address target, uint256 value, bytes memory data) internal pure returns (Seal.Call[] memory c) {
        c = new Seal.Call[](1);
        c[0] = Seal.Call(target, value, data);
    }

    /// Falcon-signs `calls` for `seal` and submits them from the relayer.
    function _exec(Seal seal, bytes memory pk, Seal.Call[] memory calls, uint256 fee)
        internal
        returns (bytes[] memory)
    {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, pk, calls, deadline, fee);
        vm.prank(relayer);
        return seal.execute(calls, deadline, fee, pk, sig);
    }

    function _signExec(Seal seal, bytes memory pk, Seal.Call[] memory calls, uint256 deadline, uint256 fee)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = seal.executeDigest(calls, deadline, fee, seal.nonce());
        return falcon.sign(pk, abi.encodePacked(digest));
    }

    function _possession(Seal seal, bytes memory newPk) internal view returns (bytes memory) {
        return falcon.sign(newPk, abi.encodePacked(seal.possessionDigest(keccak256(newPk))));
    }

    function _mint(address to, uint256 quantity) internal {
        if (vm.getBlockTimestamp() < mintStart) vm.warp(mintStart);
        vm.prank(alice);
        boys.mint{value: boys.PRICE() * quantity}(to, quantity);
    }

    function _sellOut() internal {
        uint256 left = boys.MAX_SUPPLY() - boys.totalMinted();
        while (left > 0) {
            uint256 n = left > 10 ? 10 : left;
            vm.deal(alice, 100 ether);
            _mint(alice, n);
            left -= n;
        }
    }

    /// Makes a canary rung fall: commit, wait a block, reveal.
    function _breakRung(uint256 rung) internal {
        address claimant = makeAddr("quantum attacker");
        canary.commit(canary.commitmentFor(rung, canaryKey[rung], claimant));
        vm.roll(vm.getBlockNumber() + 1);
        canary.reveal(rung, canaryKey[rung], claimant);
    }
}
