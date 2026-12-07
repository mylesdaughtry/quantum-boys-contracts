// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {Seal} from "./Seal.sol";
import {VerifierRegistry} from "./VerifierRegistry.sol";

/// @title  Seal factory
/// @notice Makes Seals and keeps the list of real ones. The Boys treat a Boy as sealed when its
///         owner is on this list.
///
///         Each Seal's address follows from its keys, so a holder can see it before creating it.
///         Creating one needs a Falcon signature from the new key (proof of possession), so a
///         mistyped key can't produce a Seal nobody can use.
contract SealFactory {
    uint8 public constant FALCON = 1;
    bytes32 internal constant CREATE_TAG = keccak256("QB-SEAL-v1:create");

    VerifierRegistry public immutable registry;
    address public immutable implementation;

    mapping(address seal => bool) public isSeal;

    event SealCreated(address indexed seal, bytes32 indexed keyHash, uint8 backupAlg, bytes32 backupKeyHash);

    error BadBackup();
    error BadSignature();
    error SealExists();

    constructor(VerifierRegistry registry_) {
        registry = registry_;
        implementation = address(new Seal(registry_, address(this)));
    }

    function sealAddress(bytes32 keyHash, uint8 backupAlg, bytes32 backupKeyHash) public view returns (address) {
        return Clones.predictDeterministicAddress(implementation, _salt(keyHash, backupAlg, backupKeyHash));
    }

    /// @notice The message the new Falcon key signs to create its Seal.
    function createDigest(bytes32 keyHash, uint8 backupAlg, bytes32 backupKeyHash) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                CREATE_TAG,
                block.chainid,
                address(this),
                sealAddress(keyHash, backupAlg, backupKeyHash),
                keyHash,
                backupAlg,
                backupKeyHash
            )
        );
    }

    /// @notice Anyone can submit this; the possession signature is what authorizes it.
    function createSeal(
        bytes calldata publicKey,
        uint8 backupAlg,
        bytes32 backupKeyHash,
        bytes calldata possessionSignature
    ) external returns (address seal) {
        if (backupAlg == FALCON || backupKeyHash == 0 || registry.verifierOf(backupAlg) == address(0)) {
            revert BadBackup();
        }
        bytes32 keyHash = keccak256(publicKey);
        if (isSeal[sealAddress(keyHash, backupAlg, backupKeyHash)]) revert SealExists();
        bytes32 digest = createDigest(keyHash, backupAlg, backupKeyHash);
        if (!registry.verify(FALCON, publicKey, abi.encodePacked(digest), possessionSignature)) revert BadSignature();

        seal = Clones.cloneDeterministic(implementation, _salt(keyHash, backupAlg, backupKeyHash));
        Seal(payable(seal)).initialize(keyHash, backupAlg, backupKeyHash);
        isSeal[seal] = true;
        emit SealCreated(seal, keyHash, backupAlg, backupKeyHash);
    }

    function _salt(bytes32 keyHash, uint8 backupAlg, bytes32 backupKeyHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(keyHash, backupAlg, backupKeyHash));
    }
}
