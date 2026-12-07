// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

// PoC: recovery-digest-newkey-unpinned  (test-adequacy finding, not a bug in the shipped code)
//
// The shipped Seal.recoveryDigest DOES bind newKeyHash:
//     keccak256(abi.encode(RECOVER_TAG, block.chainid, address(this), recoveryNonce_, newKeyHash))
// The finding is that no test in contracts/test (61 tests), the canary suite, or
// audit/invariants (QBHandler.startRecovery variants: replay, wrong backup key, Falcon-as-backup)
// fails if that last field is removed (mutant S47). Every test signs recoveryDigest(keccak(pk), n)
// and submits the same pk, so a signature that does not cover the key looks just as good.
//
// This file shows both halves:
//   test_shipped_backupSignatureIsBoundToTheNewKey   the missing regression test. Passes on the
//                                                    shipped Seal; fails if S47 is applied to src/.
//   test_mutantS47_frontRunnerTakesOverSealedBoy     what S47 would cost: the shipped Seal's
//                                                    implementation is replaced (vm.etch) with
//                                                    SealS47 (below: an exact copy of Seal.sol with
//                                                    only the newKeyHash field dropped). A mempool
//                                                    watcher re-submits Alice's own backup signature
//                                                    with his key, and 7 days later owns her sealed
//                                                    Boy and her ETH. No forged signature is used:
//                                                    the attacker only replays Alice's bytes.
//
// Run (imports are root-relative, so this compiles from test/poc/ or from audit/pocs/ copied
// into test/):
//     forge test --match-path test/poc/recovery-digest-newkey-unpinned.t.sol -vv

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {Base} from "test/Base.t.sol";
import {Seal} from "src/seal/Seal.sol";
import {VerifierRegistry} from "src/seal/VerifierRegistry.sol";

contract RecoveryDigestNewKeyUnpinnedPoC is Base {
    address attacker = makeAddr("mempool watcher");
    bytes aliceNewPk = bytes("alice replacement falcon");
    bytes attackerPk = bytes("attacker falcon");

    /// Alice's wallet signs a recovery to `aliceNewPk` with her SLH-DSA backup key, exactly as an
    /// off-chain wallet would (by calling recoveryDigest on her Seal).
    function _aliceBackupSignature(Seal seal) internal view returns (bytes memory) {
        bytes32 d = seal.recoveryDigest(keccak256(aliceNewPk), seal.recoveryNonce());
        return slh.sign(aliceBackupPk, abi.encodePacked(d));
    }

    /// THE MISSING TEST. On the shipped Seal the backup signature covers the new key, so it cannot
    /// be re-pointed at another key. (Fails, i.e. kills S47, if S47 is applied to src/.)
    function test_shipped_backupSignatureIsBoundToTheNewKey() public {
        Seal seal = _aliceSeal();
        bytes memory sig = _aliceBackupSignature(seal);

        vm.prank(attacker);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(keccak256(attackerPk), aliceBackupPk, sig);

        seal.startRecovery(keccak256(aliceNewPk), aliceBackupPk, sig); // Alice's own tx still works
        assertEq(seal.pendingKeyHash(), keccak256(aliceNewPk));
    }

    /// WHAT S47 WOULD COST. Same scenario, Seal implementation swapped for the S47 mutant.
    function test_mutantS47_frontRunnerTakesOverSealedBoy() public {
        // Every Seal is a minimal proxy of factory.implementation(); replace its code with S47.
        // (Constructor args are the same, so the immutables in the runtime code match.)
        vm.etch(factory.implementation(), address(new SealS47(registry, address(factory))).code);

        Seal seal = _aliceSeal();
        _mint(address(seal), 1); // Boy #1 is born sealed
        assertTrue(boys.isSealed(1));
        vm.deal(address(seal), 2 ether);

        // (1) Alice lost her Falcon key. Her wallet signs a recovery to aliceNewPk with the backup
        //     key and broadcasts startRecovery(keccak(aliceNewPk), backupPk, sig).
        bytes memory sig = _aliceBackupSignature(seal);
        uint256 n = seal.recoveryNonce();

        // (2) A mempool watcher copies backupPk and sig from her pending tx and front-runs with
        //     his own key. The digest no longer covers the key, so Alice's signature verifies.
        vm.prank(attacker);
        seal.startRecovery(keccak256(attackerPk), aliceBackupPk, sig);
        assertEq(seal.pendingKeyHash(), keccak256(attackerPk));
        assertEq(seal.recoveryNonce(), n + 1);

        //     Alice's tx lands next and reverts: her signature was for nonce n.
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(keccak256(aliceNewPk), aliceBackupPk, sig);

        // (3) Alice can't cancel (cancelRecovery needs execute, i.e. the lost Falcon key). If she
        //     signs again, the same front-run works again: show it once more at nonce n+1.
        bytes memory sig2 = _aliceBackupSignature(seal);
        vm.prank(attacker);
        seal.startRecovery(keccak256(attackerPk), aliceBackupPk, sig2);
        vm.expectRevert(Seal.BadSignature.selector);
        seal.startRecovery(keccak256(aliceNewPk), aliceBackupPk, sig2);

        // (4) 7 days later the attacker finishes the recovery with his own key and empties the Seal.
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory pop = _possession(seal, attackerPk);
        vm.prank(attacker);
        seal.finishRecovery(attackerPk, pop);
        assertEq(seal.keyHash(), keccak256(attackerPk));

        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(seal), attacker, 1)));
        calls[1] = Seal.Call(attacker, 2 ether, "");
        _exec(seal, attackerPk, calls, 0);

        assertEq(boys.ownerOf(1), attacker, "sealed Boy taken by the front-runner");
        assertEq(attacker.balance, 2 ether, "Seal's ETH taken by the front-runner");
        assertEq(address(seal).balance, 0);
    }
}

// ============================================================================================
// Mutant S47: generated from src/seal/Seal.sol; the ONLY difference is the line marked "S47".
// ============================================================================================

/// @title  SealS47: byte-for-byte copy of src/seal/Seal.sol except recoveryDigest (mutant S47)
/// @notice A wallet that only acts on a post-quantum signature. Sealing a Boy means moving it into
///         its owner's Seal; anything else held in the Seal gets the same protection.
///
///         Two keys, stored only as hashes (the full public key arrives with each signature):
///           - Falcon-512, for everyday use. Every action is a Falcon-signed message.
///           - A backup key of a different family (SLH-DSA or ML-DSA-87), kept offline. It can
///             replace a lost Falcon key after RECOVERY_DELAY; the Falcon key can cancel that.
///
///         Anyone can submit a signed action, so a relayer can pay the gas. The owner can sign a
///         fee for the relayer, paid from the Seal's ETH.
///
///         Seals are minimal proxies made by SealFactory. There is no admin and no upgrade. The
///         only thing that can change underneath is the verifier, through VerifierRegistry.
contract SealS47 is IERC1271, IERC721Receiver, IERC1155Receiver {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint8 public constant FALCON = 1;
    uint256 public constant RECOVERY_DELAY = 7 days;

    bytes32 internal constant EXECUTE_TAG = keccak256("QB-SEAL-v1:execute");
    bytes32 internal constant ERC1271_TAG = keccak256("QB-SEAL-v1:erc1271");
    bytes32 internal constant RECOVER_TAG = keccak256("QB-SEAL-v1:recover");
    bytes32 internal constant POSSESSION_TAG = keccak256("QB-SEAL-v1:possession");

    VerifierRegistry public immutable registry;
    address public immutable factory;

    bytes32 public keyHash; // keccak256 of the Falcon public key
    uint8 public backupAlg;
    bytes32 public backupKeyHash; // keccak256 of the backup public key
    uint256 public nonce;
    uint256 public recoveryNonce;
    bytes32 public pendingKeyHash; // set while a recovery is waiting
    uint64 public recoveryReadyAt;

    event Initialized(bytes32 keyHash, uint8 backupAlg, bytes32 backupKeyHash);
    event Executed(uint256 indexed nonce, address indexed relayer, uint256 fee);
    event KeyRotated(bytes32 oldKeyHash, bytes32 newKeyHash);
    event BackupChanged(uint8 alg, bytes32 keyHash);
    event RecoveryStarted(bytes32 newKeyHash, uint256 readyAt);
    event RecoveryCancelled();
    event RecoveryFinished(bytes32 newKeyHash);

    error NotFactory();
    error AlreadyInitialized();
    error NotSelf();
    error Expired();
    error WrongKey();
    error BadSignature();
    error CallFailed(uint256 index, bytes reason);
    error FeeFailed();
    error BadBackup();
    error NoRecovery();
    error RecoveryNotReady();

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    constructor(VerifierRegistry registry_, address factory_) {
        registry = registry_;
        factory = factory_;
        keyHash = bytes32(uint256(1)); // the implementation itself can never be set up or used
    }

    function initialize(bytes32 keyHash_, uint8 backupAlg_, bytes32 backupKeyHash_) external {
        if (msg.sender != factory) revert NotFactory();
        if (keyHash != 0) revert AlreadyInitialized();
        keyHash = keyHash_;
        backupAlg = backupAlg_;
        backupKeyHash = backupKeyHash_;
        emit Initialized(keyHash_, backupAlg_, backupKeyHash_);
    }

    // ------------------------------------------------------------------ actions

    /// @notice Runs `calls` if the Falcon key signed executeDigest(calls, deadline, relayerFee, nonce).
    ///         Pays `relayerFee` from the Seal to whoever submitted it.
    function execute(
        Call[] calldata calls,
        uint256 deadline,
        uint256 relayerFee,
        bytes calldata publicKey,
        bytes calldata signature
    ) external returns (bytes[] memory results) {
        if (block.timestamp > deadline) revert Expired();
        if (keccak256(publicKey) != keyHash) revert WrongKey();
        uint256 n = nonce;
        bytes32 digest = executeDigest(calls, deadline, relayerFee, n);
        if (!registry.verify(FALCON, publicKey, abi.encodePacked(digest), signature)) revert BadSignature();
        nonce = n + 1;

        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert CallFailed(i, ret);
            results[i] = ret;
        }
        if (relayerFee != 0) {
            (bool paid,) = msg.sender.call{value: relayerFee}("");
            if (!paid) revert FeeFailed();
        }
        emit Executed(n, msg.sender, relayerFee);
    }

    /// @notice The message the Falcon key signs for execute.
    function executeDigest(Call[] calldata calls, uint256 deadline, uint256 relayerFee, uint256 nonce_)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                EXECUTE_TAG, block.chainid, address(this), nonce_, keccak256(abi.encode(calls)), deadline, relayerFee
            )
        );
    }

    /// @notice ERC-1271, so marketplaces can accept orders signed by a Seal.
    ///         `signature` is abi.encode(falconPublicKey, falconSignature) over erc1271Digest(hash).
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (bytes memory publicKey, bytes memory sig) = abi.decode(signature, (bytes, bytes));
        if (keccak256(publicKey) != keyHash) return 0xffffffff;
        bool ok = registry.verify(FALCON, publicKey, abi.encodePacked(erc1271Digest(hash)), sig);
        return ok ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(ERC1271_TAG, block.chainid, address(this), hash));
    }

    // ------------------------------------------------------------------ key management (through execute)

    /// @notice Replace the Falcon key. The new key must sign possessionDigest(its hash), so a
    ///         typo can't lock the Seal. Also cancels any pending recovery.
    function rotateKey(bytes calldata newPublicKey, bytes calldata possessionSignature) external onlySelf {
        bytes32 newHash = keccak256(newPublicKey);
        _requirePossession(newPublicKey, possessionSignature);
        emit KeyRotated(keyHash, newHash);
        keyHash = newHash;
        _clearRecovery();
    }

    /// @notice Replace the backup key. Its possession is checked off-chain, in the backup ceremony.
    ///         Also cancels any recovery the old backup key started (e.g. if it was stolen).
    function setBackup(uint8 alg, bytes32 newBackupKeyHash) external onlySelf {
        if (alg == FALCON || newBackupKeyHash == 0 || registry.verifierOf(alg) == address(0)) revert BadBackup();
        backupAlg = alg;
        backupKeyHash = newBackupKeyHash;
        _clearRecovery();
        emit BackupChanged(alg, newBackupKeyHash);
    }

    function cancelRecovery() external onlySelf {
        _clearRecovery();
        emit RecoveryCancelled();
    }

    // ------------------------------------------------------------------ recovery (backup key)

    /// @notice The backup key asks to replace the Falcon key with `newKeyHash` after RECOVERY_DELAY.
    function startRecovery(bytes32 newKeyHash, bytes calldata backupPublicKey, bytes calldata backupSignature)
        external
    {
        if (newKeyHash == 0) revert WrongKey();
        if (keccak256(backupPublicKey) != backupKeyHash) revert WrongKey();
        uint256 n = recoveryNonce;
        bytes32 digest = recoveryDigest(newKeyHash, n);
        if (!registry.verify(backupAlg, backupPublicKey, abi.encodePacked(digest), backupSignature)) {
            revert BadSignature();
        }
        recoveryNonce = n + 1;
        pendingKeyHash = newKeyHash;
        recoveryReadyAt = uint64(block.timestamp + RECOVERY_DELAY);
        emit RecoveryStarted(newKeyHash, recoveryReadyAt);
    }

    function recoveryDigest(bytes32 newKeyHash, uint256 recoveryNonce_) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER_TAG, block.chainid, address(this), recoveryNonce_)); // S47: newKeyHash dropped
    }

    /// @notice After the delay, anyone can finish a recovery by showing the new key and its
    ///         proof of possession.
    function finishRecovery(bytes calldata newPublicKey, bytes calldata possessionSignature) external {
        bytes32 newHash = keccak256(newPublicKey);
        if (pendingKeyHash == 0 || newHash != pendingKeyHash) revert NoRecovery();
        if (block.timestamp < recoveryReadyAt) revert RecoveryNotReady();
        _requirePossession(newPublicKey, possessionSignature);
        emit KeyRotated(keyHash, newHash);
        keyHash = newHash;
        _clearRecovery();
        emit RecoveryFinished(newHash);
    }

    function possessionDigest(bytes32 keyHash_) public view returns (bytes32) {
        return keccak256(abi.encode(POSSESSION_TAG, block.chainid, address(this), keyHash_));
    }

    function _requirePossession(bytes calldata publicKey, bytes calldata signature) internal view {
        bytes32 digest = possessionDigest(keccak256(publicKey));
        if (!registry.verify(FALCON, publicKey, abi.encodePacked(digest), signature)) revert BadSignature();
    }

    function _clearRecovery() internal {
        pendingKeyHash = 0;
        recoveryReadyAt = 0;
    }

    // ------------------------------------------------------------------ receiving

    receive() external payable {}

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC1155Receiver.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return IERC1155Receiver.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IERC1271).interfaceId
            || interfaceId == type(IERC721Receiver).interfaceId || interfaceId == type(IERC1155Receiver).interfaceId;
    }
}
