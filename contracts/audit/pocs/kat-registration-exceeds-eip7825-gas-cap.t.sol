// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";

/// TEST ONLY. Stands in for a real verifier's COST: it burns `burn` gas on every call (a real
/// Falcon / SLH-DSA verifier does the full computation for valid and invalid inputs alike), and
/// accepts exactly one (publicKey, message, signature) triple, so the registry's 3-part
/// known-answer test passes for the right KAT and fails for altered copies.
contract SizedVerifier is IPQVerifier {
    uint256 public immutable burn;
    bytes32 public immutable answer;

    constructor(uint256 burn_, bytes32 answer_) {
        burn = burn_;
        answer = answer_;
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        uint256 start = gasleft();
        while (start - gasleft() < burn) {}
        return keccak256(abi.encode(publicKey, message, signature)) == answer;
    }
}

/// EIP-7825 (Fusaka, live on mainnet since Dec 2025): no transaction may use more than 2^24 gas.
///
/// The registry constructor runs 3 full verifications per algorithm AND writes each KAT to
/// fresh storage (~690 gas per byte) in ONE transaction, and it is the only way to register an
/// algorithm before a governor exists. KAT sizes below are the standard ones (FIPS 205 / FIPS 204,
/// Falcon-512 spec); Falcon's per-verify cost is the README's own upper estimate (3.8M).
contract KatRegistrationExceedsCapPoC is Base {
    uint256 constant TX_GAS_CAP = 1 << 24; // 16,777,216

    // Falcon-512: pk 897 B, padded signature 666 B. SLH-DSA-SHA2-128s: pk 32 B, sig 7,856 B
    // (the SMALLEST SLH-DSA signature). Messages are 32-byte digests, as the Seal signs.
    uint256 constant FALCON_PK = 897;
    uint256 constant FALCON_SIG = 666;
    uint256 constant SLH128S_PK = 32;
    uint256 constant SLH128S_SIG = 7856;

    uint256 constant FALCON_VERIFY_GAS = 3_800_000; // README: "Falcon adds ~1.4M-3.8M gas"

    function _bytes(uint256 len, bytes32 seed) internal pure returns (bytes memory b) {
        b = new bytes(len);
        bytes32 h = seed;
        for (uint256 i; i < len; ++i) {
            if (i % 32 == 0) h = keccak256(abi.encode(h, i));
            b[i] = h[i % 32] == 0 ? bytes1(0x5a) : h[i % 32]; // high-entropy, no zero bytes
        }
    }

    function _kat(uint256 pkLen, uint256 sigLen, bytes32 seed)
        internal
        pure
        returns (VerifierRegistry.KnownAnswer memory k)
    {
        k.publicKey = _bytes(pkLen, keccak256(abi.encode(seed, "pk")));
        k.message = _bytes(32, keccak256(abi.encode(seed, "msg")));
        k.signature = _bytes(sigLen, keccak256(abi.encode(seed, "sig")));
    }

    function _verifier(uint256 burn, VerifierRegistry.KnownAnswer memory k) internal returns (address) {
        return address(new SizedVerifier(burn, keccak256(abi.encode(k.publicKey, k.message, k.signature))));
    }

    /// Execution gas of the registry's creation (a lower bound on the deploy tx's gas: the tx also
    /// pays 53,000 intrinsic + calldata for the KATs).
    function _deployGas(uint8[] memory algs, address[] memory vs, VerifierRegistry.KnownAnswer[] memory ks)
        internal
        returns (VerifierRegistry r, uint256 used)
    {
        uint256 g = gasleft();
        r = new VerifierRegistry(algs, vs, ks);
        used = g - gasleft();
    }

    function test_poc_launchWithBackupImpossible_falconOnlyDeadlocks() public {
        VerifierRegistry.KnownAnswer memory fk = _kat(FALCON_PK, FALCON_SIG, "falcon");
        VerifierRegistry.KnownAnswer memory sk = _kat(SLH128S_PK, SLH128S_SIG, "slh-128s");
        address realFalcon = _verifier(FALCON_VERIFY_GAS, fk);
        address freeSlh = _verifier(0, sk); // SLH-DSA verification modelled as FREE

        // 1) Falcon + SLH-DSA backup in the constructor (the only pre-governor path): over the cap
        //    even though SLH verification costs nothing here.
        uint8[] memory a2 = new uint8[](2);
        (a2[0], a2[1]) = (FALCON, SLH);
        address[] memory v2 = new address[](2);
        (v2[0], v2[1]) = (realFalcon, freeSlh);
        VerifierRegistry.KnownAnswer[] memory k2 = new VerifierRegistry.KnownAnswer[](2);
        (k2[0], k2[1]) = (fk, sk);
        (, uint256 bothGas) = _deployGas(a2, v2, k2);
        emit log_named_uint("constructor Falcon(3.8M)+SLH-128s(free) execution gas", bothGas);
        assertGt(bothGas, TX_GAS_CAP, "Falcon + backup constructor must exceed the EIP-7825 cap");

        // Floor with zero-cost verifiers: what's left for 3*(V_falcon + V_slh).
        {
            address[] memory v0 = new address[](2);
            (v0[0], v0[1]) = (_verifier(0, fk), freeSlh);
            (, uint256 floorGas) = _deployGas(a2, v0, k2);
            emit log_named_uint("constructor floor (free verifiers)", floorGas);
            emit log_named_uint("max V_falcon + V_slh that fits", (TX_GAS_CAP - floorGas) / 3);
        }

        // 2) Fallback: a Falcon-only registry does fit ...
        uint8[] memory a1 = new uint8[](1);
        a1[0] = FALCON;
        address[] memory v1 = new address[](1);
        v1[0] = realFalcon;
        VerifierRegistry.KnownAnswer[] memory k1 = new VerifierRegistry.KnownAnswer[](1);
        k1[0] = fk;
        (VerifierRegistry r, uint256 oneGas) = _deployGas(a1, v1, k1);
        emit log_named_uint("constructor Falcon-only execution gas", oneGas);
        assertLt(oneGas, TX_GAS_CAP);
        SealFactory f = new SealFactory(r);

        // 3) ... but there is no other way to register the backup algorithm before a governor:
        //    no deployer path (one algorithm per transaction), and propose is governor-only.
        (bool added,) = address(r).call(
            abi.encodeWithSignature("addInitial(uint8,address,(bytes,bytes,bytes))", SLH, freeSlh, sk)
        );
        assertFalse(added, "no per-algorithm setup path exists");
        vm.expectRevert(VerifierRegistry.NotGovernor.selector);
        r.propose(SLH, freeSlh, sk);
        assertEq(r.verifierOf(SLH), address(0));

        // 4) Without a backup verifier, NO Seal can be created (for any backup algorithm), so the
        //    intended governor - a Seal - can never exist: governance by a post-quantum key is
        //    deadlocked, and holders cannot seal at all.
        bytes32 keyHash = keccak256(bytes("council falcon"));
        for (uint256 alg; alg < 256; ++alg) {
            vm.expectRevert(SealFactory.BadBackup.selector);
            f.createSeal(bytes("council falcon"), uint8(alg), keccak256("backup"), hex"00");
        }
        address councilSeal = f.sealAddress(keyHash, SLH, keccak256("backup"));
        vm.expectRevert(VerifierRegistry.GovernorMustBeContract.selector);
        r.setGovernor(councilSeal);
        assertEq(r.governor(), address(0));
    }
}
