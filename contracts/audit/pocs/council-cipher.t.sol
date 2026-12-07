// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";

/// Passes the stored KAT (defers to the honest mock) but also accepts one magic signature.
contract MagicBackdoor is IPQVerifier {
    IPQVerifier immutable inner;

    constructor(IPQVerifier inner_) {
        inner = inner_;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        if (keccak256(s) == keccak256("magic")) return true;
        return inner.verify(pk, m, s);
    }
}

contract CipherPoC is Base {
    address attacker = makeAddr("attacker");

    /// Models a Falcon-512 break (or a forgeable alg-1 verifier): the mock lets anyone who knows
    /// the public key sign, which is exactly the capability a Falcon forger has. The owner still
    /// holds an honest SLH-DSA backup, a "different family". It gives no protection.
    function test_falconBreak_forgerOverridesDifferentFamilyBackup() public {
        Seal s = _aliceSeal();
        _mint(address(s), 2);
        assertTrue(boys.isSealed(1) && boys.isSealed(2));

        // Alice sees the break coming and starts a backup recovery to a fresh key first.
        bytes memory aliceNewPk = bytes("alice fresh key");
        bytes32 rd = s.recoveryDigest(keccak256(aliceNewPk), s.recoveryNonce());
        bytes memory bsig = slh.sign(aliceBackupPk, abi.encodePacked(rd));
        s.startRecovery(keccak256(aliceNewPk), aliceBackupPk, bsig);
        assertEq(s.pendingKeyHash(), keccak256(aliceNewPk));

        // The forger, holding only Alice's PUBLIC Falcon key (it is in createSeal calldata),
        // forges one execute: replace the backup (kills Alice's recovery) and take both Boys.
        bytes memory attackerBackup = bytes("attacker backup");
        Seal.Call[] memory c = new Seal.Call[](3);
        c[0] = Seal.Call(address(s), 0, abi.encodeCall(Seal.setBackup, (SLH, keccak256(attackerBackup))));
        c[1] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(s), attacker, 1)));
        c[2] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(s), attacker, 2)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory forged = _signExec(s, alicePk, c, deadline, 0); // "forgery"
        vm.prank(attacker);
        s.execute(c, deadline, 0, alicePk, forged);

        assertEq(boys.ownerOf(1), attacker);
        assertEq(boys.ownerOf(2), attacker);
        assertEq(s.pendingKeyHash(), bytes32(0), "Alice's SLH-DSA recovery was wiped");
        assertEq(s.backupKeyHash(), keccak256(attackerBackup), "Alice's SLH-DSA key no longer counts");

        // Alice's honest, unbroken SLH-DSA key can no longer even start a recovery.
        rd = s.recoveryDigest(keccak256(aliceNewPk), s.recoveryNonce());
        bsig = slh.sign(aliceBackupPk, abi.encodePacked(rd));
        vm.expectRevert(Seal.WrongKey.selector);
        s.startRecovery(keccak256(aliceNewPk), aliceBackupPk, bsig);
    }

    /// The governor is a Seal, so it inherits the 7-day backup recovery. One stolen SLH-DSA backup
    /// key captures governance in 7 days (shorter than the 30-day verifier timelock it fronts) if
    /// the single Falcon key holder misses the RecoveryStarted event; 30 days later, every Boy.
    function test_governorBackupTheft_capturesGovernanceIn7Days_thenEverySealedBoy() public {
        bytes memory councilPk = bytes("council falcon");
        bytes memory councilBackupPk = bytes("council backup");
        Seal council = _sealFor(councilPk, councilBackupPk);
        registry.setGovernor(address(council));

        Seal aliceS = _aliceSeal();
        _mint(address(aliceS), 1);

        // Thief holds only the council's backup key.
        bytes memory thiefPk = bytes("thief falcon");
        bytes32 rd = council.recoveryDigest(keccak256(thiefPk), council.recoveryNonce());
        council.startRecovery(keccak256(thiefPk), councilBackupPk, slh.sign(councilBackupPk, abi.encodePacked(rd)));
        uint256 t0 = vm.getBlockTimestamp();
        vm.warp(t0 + 7 days);
        council.finishRecovery(thiefPk, _possession(council, thiefPk));
        assertEq(council.keyHash(), keccak256(thiefPk), "governor captured after 7 days");

        // Now the thief is the governor: propose a KAT-passing backdoor.
        MagicBackdoor bd = new MagicBackdoor(IPQVerifier(address(falcon)));
        VerifierRegistry.KnownAnswer memory none;
        _exec(council, thiefPk, _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, address(bd), none))), 0);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON);

        Seal.Call[] memory c = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(aliceS), attacker, 1)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        vm.prank(attacker);
        aliceS.execute(c, deadline, 0, alicePk, bytes("magic"));
        assertEq(boys.ownerOf(1), attacker);
        assertEq(vm.getBlockTimestamp() - t0, 37 days);
    }
}

/// A plausible gas-saving adapter bug: ETHFALCON's verifier takes the key in NTT form (ntth), so
/// the adapter lets a signature carry a precomputed "key hint" after the 40-byte signature and
/// uses it instead of re-deriving it from `publicKey`, without checking the two match. With no
/// hint it uses `publicKey`, so it is a perfect verifier on every input the KAT ever tries.
contract KeyHintAdapter is IPQVerifier {
    IPQVerifier immutable inner;

    constructor(IPQVerifier inner_) {
        inner = inner_;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        if (s.length > 40) return inner.verify(s[40:], m, s[:40]); // BUG: hint never checked against pk
        return inner.verify(pk, m, s);
    }
}

contract CipherKeyBindingPoC is Base {
    address attacker = makeAddr("attacker");
    bytes attackerPk = bytes("attacker's own falcon key");

    /// The registry's KAT mutates the message and the signature but never the public key, so a
    /// verifier that ignores `publicKey` passes it at propose AND at activate. Then anyone signs
    /// with their OWN key and moves every sealed Boy. No victim key is ever used to sign.
    function test_kat_neverMutatesPublicKey_keyIgnoringAdapterPasses_everySealForgeable() public {
        Seal council = _sealFor(bytes("council falcon"), bytes("council backup"));
        registry.setGovernor(address(council));
        Seal s = _aliceSeal();
        _mint(address(s), 1);

        KeyHintAdapter bad = new KeyHintAdapter(IPQVerifier(address(falcon)));
        VerifierRegistry.KnownAnswer memory none;
        _exec(council, bytes("council falcon"),
            _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, address(bad), none))), 0);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON); // KAT re-run: passes
        assertEq(registry.verifierOf(FALCON), address(bad));

        Seal.Call[] memory c = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(s), attacker, 1)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 d = s.executeDigest(c, deadline, 0, s.nonce());
        bytes memory sig = bytes.concat(falcon.sign(attackerPk, abi.encodePacked(d)), attackerPk); // attacker's key
        vm.prank(attacker);
        s.execute(c, deadline, 0, alicePk, sig); // alicePk only matches keyHash; never verified against
        assertEq(boys.ownerOf(1), attacker);
    }
}

/// Signature format defined as sig(40) || key material (as if ETHFALCON's ntth were shipped in the
/// signature blob). It ALWAYS ignores `publicKey`.
contract SigCarriesKeyAdapter is IPQVerifier {
    IPQVerifier immutable inner;

    constructor(IPQVerifier inner_) {
        inner = inner_;
    }

    function verify(bytes calldata, bytes calldata m, bytes calldata s) external view returns (bool) {
        if (s.length <= 40) return false;
        return inner.verify(s[40:], m, s[:40]);
    }
}

contract CipherLaunchKeyBindingPoC is Base {
    function test_launchAdapterIgnoringPublicKey_passesConstructorKat_noTimelock() public {
        SigCarriesKeyAdapter bad = new SigCarriesKeyAdapter(IPQVerifier(address(falcon)));
        VerifierRegistry.KnownAnswer memory k;
        k.publicKey = bytes("known-answer public key");
        k.message = bytes("known-answer message");
        k.signature = bytes.concat(falcon.sign(k.publicKey, k.message), k.publicKey);

        uint8[] memory algs = new uint8[](2);
        algs[0] = FALCON;
        algs[1] = SLH;
        address[] memory vs = new address[](2);
        vs[0] = address(bad);
        vs[1] = address(slh);
        VerifierRegistry.KnownAnswer[] memory kats = new VerifierRegistry.KnownAnswer[](2);
        kats[0] = k;
        kats[1] = _kat(slh);
        VerifierRegistry reg = new VerifierRegistry(algs, vs, kats); // passes all three probes
        assertEq(reg.verifierOf(FALCON), address(bad));

        // A one-line extra probe (same message and signature, a different public key) rejects it:
        bytes memory otherPk = bytes.concat(k.publicKey);
        otherPk[0] = otherPk[0] ^ 0x01;
        assertTrue(bad.verify(otherPk, k.message, k.signature), "wrong-key probe would have caught this");

        // Any Seal on this registry: the attacker signs with HIS key, names the victim's key.
        bytes memory attackerPk = bytes("attacker key");
        bytes memory msg_ = abi.encodePacked(keccak256("any victim digest"));
        assertTrue(reg.verify(FALCON, alicePk, msg_, bytes.concat(falcon.sign(attackerPk, msg_), attackerPk)));
    }
}
