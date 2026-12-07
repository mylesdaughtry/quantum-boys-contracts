// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {QuantumBoys} from "../../src/QuantumBoys.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";

/// TEST ONLY. Stand-in for a Falcon-512 adapter taking NIST-encoded 897-byte public keys
/// (0x09 header + 512 x 14-bit coefficients). The "signature" is the same forgeable hash as the
/// project mock (its forgeability is not the point). What matters is key decoding:
///   - lenient: reads the first 897 bytes and ignores anything after them (a fixed-size decode).
///   - strict:  requires exactly 897 bytes and the 0x09 header.
/// Both accept exactly the same (canonical key, message, signature) triples, so both pass the
/// registry's stored known-answer test.
contract FalconLikeVerifier is IPQVerifier {
    bytes32 public constant DOMAIN = keccak256("falcon-like");
    bool public immutable strict;

    constructor(bool strict_) {
        strict = strict_;
    }

    function sign(bytes memory canonicalPk, bytes memory message) public pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(DOMAIN, canonicalPk, message)), bytes8(0x5151515151515151));
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (publicKey.length < 897) return false;
        if (strict && (publicKey.length != 897 || publicKey[0] != 0x09)) return false;
        return keccak256(signature) == keccak256(sign(publicKey[:897], message));
    }
}

contract NoncanonicalKeyPinnedLockoutPoC is Base {
    FalconLikeVerifier lenient;
    FalconLikeVerifier strict;
    Seal council;
    bytes councilPk;
    bytes aliceCanon; // the key alice's Falcon secret key really belongs to (897 bytes)
    bytes aliceBad; // the same key with a stray trailing 0x00 (898 bytes)

    /// A fake but well-formed NIST Falcon-512 public key: 0x09 header + 896 bytes.
    function _key(string memory seed) internal pure returns (bytes memory k) {
        k = new bytes(897);
        k[0] = 0x09;
        for (uint256 i = 1; i < 897; ++i) {
            k[i] = keccak256(abi.encode(seed, i))[0];
        }
    }

    function setUp() public override {
        super.setUp();
        // Rebuild the stack with the LENIENT adapter as the live Falcon verifier.
        lenient = new FalconLikeVerifier(false);
        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(lenient);
        vs[1] = address(slh);
        VerifierRegistry.KnownAnswer[] memory kats = new VerifierRegistry.KnownAnswer[](2);
        kats[0].publicKey = _key("known-answer"); // ONE canonical key
        kats[0].message = bytes("known-answer message");
        kats[0].signature = lenient.sign(kats[0].publicKey, kats[0].message);
        kats[1] = _kat(slh);
        registry = new VerifierRegistry(algs, vs, kats);
        factory = new SealFactory(registry);
        boys = new QuantumBoys(factory, address(canary), renderer, treasury, mintStart);

        councilPk = _key("council");
        council = _create(councilPk, councilPk, bytes("council backup"));
        registry.setGovernor(address(council));

        aliceCanon = _key("alice");
        aliceBad = bytes.concat(aliceCanon, hex"00");
    }

    // ------------------------------------------------------------ helpers

    function _live() internal view returns (FalconLikeVerifier) {
        return FalconLikeVerifier(registry.verifierOf(FALCON));
    }

    /// createSeal with `submittedPk` bytes, signed by the secret key behind `canonicalPk`.
    function _create(bytes memory submittedPk, bytes memory canonicalPk, bytes memory backupPk)
        internal
        returns (Seal)
    {
        bytes32 digest = factory.createDigest(keccak256(submittedPk), SLH, keccak256(backupPk));
        bytes memory sig = _live().sign(canonicalPk, abi.encodePacked(digest));
        return Seal(payable(factory.createSeal(submittedPk, SLH, keccak256(backupPk), sig)));
    }

    function _sig(Seal s, bytes memory canonicalPk, Seal.Call[] memory calls, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        return _live().sign(canonicalPk, abi.encodePacked(s.executeDigest(calls, deadline, 0, s.nonce())));
    }

    function _run(Seal s, bytes memory submittedPk, bytes memory canonicalPk, Seal.Call[] memory calls) internal {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _sig(s, canonicalPk, calls, deadline);
        vm.prank(relayer);
        s.execute(calls, deadline, 0, submittedPk, sig);
    }

    /// The governor swaps in the strict verifier: it passes the stored KAT at propose and activate.
    function _swapToStrict() internal {
        strict = new FalconLikeVerifier(true);
        VerifierRegistry.KnownAnswer memory none;
        _run(
            council,
            councilPk,
            councilPk,
            _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, address(strict), none)))
        );
        vm.warp(vm.getBlockTimestamp() + registry.TIMELOCK());
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), address(strict), "strict verifier passed the KAT and is live");
    }

    /// Alice's wallet submits her key with a stray trailing byte. The lenient adapter accepts it,
    /// so the Seal pins keccak256(aliceBad). Boy #1 and 1 ETH go into it, and it works.
    function _aliceSealWithBadBytes() internal returns (Seal s) {
        s = _create(aliceBad, aliceCanon, aliceBackupPk);
        assertEq(s.keyHash(), keccak256(aliceBad));
        assertTrue(s.keyHash() != keccak256(aliceCanon));
        _mint(address(s), 1);
        vm.deal(address(s), 1 ether);
        assertTrue(boys.isSealed(1));
        // Works today: alice can act with the bytes she registered.
        _run(s, aliceBad, aliceCanon, _call(bob, 0.1 ether, ""));
        assertEq(address(s).balance, 0.9 ether);
    }

    function _moveBoyHome(Seal s) internal view returns (Seal.Call[] memory) {
        return _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(s), alice, 1)));
    }

    // ------------------------------------------------------------ tests

    /// After a KAT-passing strict verifier is activated, the Seal cannot act with either encoding.
    function test_lenientThenStrict_locksSeal() public {
        Seal s = _aliceSealWithBadBytes();
        _swapToStrict();

        Seal.Call[] memory calls = _moveBoyHome(s);
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _sig(s, aliceCanon, calls, deadline); // a genuine signature by alice's key

        vm.expectRevert(Seal.BadSignature.selector); // pinned bytes: strict decoder rejects them
        s.execute(calls, deadline, 0, aliceBad, sig);
        vm.expectRevert(Seal.WrongKey.selector); // canonical bytes: hash does not match keyHash
        s.execute(calls, deadline, 0, aliceCanon, sig);

        // rotateKey / setBackup / cancelRecovery only run through execute.
        bytes memory poss = strict.sign(aliceCanon, abi.encodePacked(s.possessionDigest(keccak256(aliceCanon))));
        vm.prank(alice);
        vm.expectRevert(Seal.NotSelf.selector);
        s.rotateKey(aliceCanon, poss);

        // ERC-1271 is dead too (no marketplace orders).
        bytes32 h = keccak256("order");
        bytes memory o = strict.sign(aliceCanon, abi.encodePacked(s.erc1271Digest(h)));
        assertEq(s.isValidSignature(h, abi.encode(aliceBad, o)), bytes4(0xffffffff));
        assertEq(s.isValidSignature(h, abi.encode(aliceCanon, o)), bytes4(0xffffffff));

        assertEq(boys.ownerOf(1), address(s), "Boy stuck in the Seal");
        assertTrue(boys.isSealed(1));
        assertEq(address(s).balance, 0.9 ether, "ETH stuck in the Seal");
    }

    /// Calibration: the backup key is the only way out, and it costs RECOVERY_DELAY (7 days).
    function test_backupRecoveryIsTheOnlyRescue() public {
        Seal s = _aliceSealWithBadBytes();
        _swapToStrict();

        bytes32 canonHash = keccak256(aliceCanon);
        bytes memory bsig = slh.sign(aliceBackupPk, abi.encodePacked(s.recoveryDigest(canonHash, 0)));
        s.startRecovery(canonHash, aliceBackupPk, bsig);
        vm.warp(vm.getBlockTimestamp() + s.RECOVERY_DELAY());
        s.finishRecovery(aliceCanon, strict.sign(aliceCanon, abi.encodePacked(s.possessionDigest(canonHash))));

        _run(s, aliceCanon, aliceCanon, _moveBoyHome(s));
        assertEq(boys.ownerOf(1), alice, "rescued through the backup key");
    }

    /// Calibration: a holder who notices during the 30-day timelock can rotate to the canonical
    /// bytes under the lenient verifier, and is then fine under the strict one.
    function test_rotateDuringTimelockAvoidsLockout() public {
        Seal s = _aliceSealWithBadBytes();
        bytes memory poss = lenient.sign(aliceCanon, abi.encodePacked(s.possessionDigest(keccak256(aliceCanon))));
        _run(s, aliceBad, aliceCanon, _call(address(s), 0, abi.encodeCall(Seal.rotateKey, (aliceCanon, poss))));
        _swapToStrict();
        _run(s, aliceCanon, aliceCanon, _moveBoyHome(s));
        assertEq(boys.ownerOf(1), alice);
    }
}
