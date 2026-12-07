// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";
import {hashToPointNIST} from "ETHFALCON/ZKNOX_HashToPoint.sol";
import {falcon_core} from "ETHFALCON/ZKNOX_falcon_core.sol";

/// @title  Falcon-512 verifier (NIST round 3, SHAKE256 hash-to-point), on ZKNox ETHFALCON
/// @notice Adapts ZKNox's Falcon core (MIT, github.com/ZKNoxHQ/ETHFALCON @ 5d60fa1) to IPQVerifier.
///         Only ZKNox's free functions are compiled in, so this contract has no storage, makes no
///         calls and reads nothing from the chain.
///
///         Encodings (ZKNox's "compact" form):
///           publicKey  1024 bytes: the public key h in the NTT domain, 32 words of 32 bytes, each
///                      word packing 16 coefficients of 16 bits (coefficient j in bits 16j..16j+15).
///                      Every coefficient must be < q = 12289, so each key has exactly one encoding.
///                      The wallet converts the 897-byte NIST key to this form once, off-chain.
///           signature  1064 bytes: the 40-byte salt, then s2 in the same compact form (1024 bytes),
///                      every coefficient < q.
///           message    any bytes.
///
///         Any other length, or a coefficient >= q in the key or in s2, returns false. ZKNox's core
///         checks both ranges and the norm bound.
contract FalconVerifier is IPQVerifier {
    uint256 public constant PUBLIC_KEY_LENGTH = 1024;
    uint256 public constant SIGNATURE_LENGTH = 1064;
    uint256 internal constant SALT_LENGTH = 40;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        pure
        returns (bool)
    {
        if (publicKey.length != PUBLIC_KEY_LENGTH || signature.length != SIGNATURE_LENGTH) return false;
        uint256[] memory ntth = new uint256[](32);
        uint256[] memory s2 = new uint256[](32);
        assembly ("memory-safe") {
            calldatacopy(add(ntth, 32), publicKey.offset, 1024)
            calldatacopy(add(s2, 32), add(signature.offset, SALT_LENGTH), 1024)
        }
        return falcon_core(s2, ntth, hashToPointNIST(signature[:SALT_LENGTH], message));
    }
}
