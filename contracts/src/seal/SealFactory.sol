// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {Seal, ORDER_DELAY_MIN, ORDER_DELAY_MAX} from "./Seal.sol";
import {VerifierRegistry} from "./VerifierRegistry.sol";
import {PQVerify} from "./PQVerify.sol";

/// @title  Seal factory
/// @notice Makes Seals and keeps the list of real ones. QuantumBoys treats a Boy as sealed when its
///         owner is on this list (and the Seal's main verifier is trusted).
///
///         Each Seal's address follows from its two keys, so a holder can see it before creating
///         it. Creating one needs a signature from both keys (proof of possession), so a mistyped
///         or wrongly encoded key, main or backup, can't produce a Seal nobody can use or recover.
///
///         Rules for a new Seal: both verifiers are launch verifiers; the backup on
///         SLH-DSA-SHA2-128s; two different keys; a wait for main-key orders from 3 to 30 days, which
///         both keys sign (it is not part of the address). Anyone can list a verifier, so new Seals start
///         only on the launch ones; a holder moves to a newer verifier with their own signature.
contract SealFactory {
    bytes32 internal constant CREATE_TAG = keccak256("QuantumBoys/SealFactory/v2:create");

    VerifierRegistry public immutable registry;
    address public immutable implementation;

    mapping(address seal => bool) public isSeal;

    event SealCreated(address indexed seal, Seal.Key main, Seal.Key backup);

    error BadKey();
    error Untrusted();
    error BadSignature();
    error SealExists();
    error BadDelay();

    constructor(VerifierRegistry registry_) {
        registry = registry_;
        implementation = address(new Seal(registry_, address(this)));
    }

    /// @notice Where the Seal for these keys lives. Reverts for keys createSeal would refuse, so a
    ///         wallet is never shown an address that can't be created.
    function sealAddress(Seal.Key calldata main, Seal.Key calldata backup) public view returns (address) {
        _checkKeys(main, backup);
        return Clones.predictDeterministicAddress(implementation, _salt(main, backup));
    }

    /// @notice The message both keys sign to create their Seal, with `orderDelay` (seconds) as
    ///         its wait for main-key orders. Reverts for a wait the Seal would refuse.
    function createDigest(Seal.Key calldata main, Seal.Key calldata backup, uint64 orderDelay)
        public
        view
        returns (bytes32)
    {
        if (orderDelay < ORDER_DELAY_MIN || orderDelay > ORDER_DELAY_MAX) revert BadDelay();
        return keccak256(
            abi.encode(CREATE_TAG, block.chainid, address(this), sealAddress(main, backup), main, backup, orderDelay)
        );
    }

    /// @notice Anyone can submit this; the two signatures are what authorize it.
    function createSeal(
        Seal.Key calldata main,
        bytes calldata mainPublicKey,
        bytes calldata mainSignature,
        Seal.Key calldata backup,
        bytes calldata backupPublicKey,
        bytes calldata backupSignature,
        uint64 orderDelay
    ) external returns (address seal) {
        bytes32 digest = createDigest(main, backup, orderDelay); // checks the keys and the wait
        bytes32 salt = _salt(main, backup);
        if (isSeal[Clones.predictDeterministicAddress(implementation, salt)]) revert SealExists();
        if (keccak256(mainPublicKey) != main.keyHash || keccak256(backupPublicKey) != backup.keyHash) revert BadKey();
        if (
            !PQVerify.check(main.verifier, mainPublicKey, digest, mainSignature)
                || !PQVerify.check(backup.verifier, backupPublicKey, digest, backupSignature)
        ) revert BadSignature();

        seal = Clones.cloneDeterministic(implementation, salt);
        Seal(payable(seal)).initialize(main, backup, orderDelay);
        isSeal[seal] = true;
        emit SealCreated(seal, main, backup);
    }

    /// @dev Both verifiers must be launch verifiers; the backup's must be SLH-DSA-SHA2-128s. A
    ///      launch verifier proved broken since still counts, so a Seal whose address already holds
    ///      Boys can always be created by the holder of its keys. Such a Seal can't act with the frozen
    ///      key; its holder gets out with the other one (a recovery, or a main-key order).
    function _checkKeys(Seal.Key calldata main, Seal.Key calldata backup) internal view {
        if (main.keyHash == 0 || backup.keyHash == 0 || main.keyHash == backup.keyHash) revert BadKey();
        if (!registry.entry(main.verifier).launch) revert Untrusted();
        if (!registry.entry(backup.verifier).launch || registry.algOf(backup.verifier) != registry.SLH_DSA_SHA2_128S()) {
            revert Untrusted();
        }
    }

    function _salt(Seal.Key calldata main, Seal.Key calldata backup) internal pure returns (bytes32) {
        return keccak256(abi.encode(main, backup));
    }
}
