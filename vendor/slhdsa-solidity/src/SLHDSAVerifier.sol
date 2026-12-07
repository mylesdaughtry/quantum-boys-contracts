// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC165} from "pq-verifier-interface/IERC165.sol";
import {IPQVerifier} from "pq-verifier-interface/IPQVerifier.sol";
import {PQAlgorithms} from "pq-verifier-interface/PQAlgorithms.sol";
import {SLHDSA} from "./SLHDSA.sol";

/// @title SLHDSAVerifier — SLH-DSA (FIPS 205) behind the shared `IPQVerifier` interface
/// @notice A deployable contract over the `SLHDSA` library, answering through
///         `IPQVerifier` (github.com/skalenetwork/pq-verifier-interface), so a caller can
///         switch between ML-DSA, SLH-DSA and FN-DSA without changing its own code.
///
///         Supported ids: the six SHA2 parameter sets, `PQAlgorithms.SLH_DSA_SHA2_128S`
///         (0x0201) through `SLH_DSA_SHA2_256F` (0x0206). The SHAKE sets (0x0211–0x0216)
///         are not implemented and, like every other id, give `false`.
///
///         Gas: only the category 1 sets, SHA2-128s (about 2.0M gas) and SHA2-128f (about
///         5.5M), fit in an Ethereum transaction (EIP-7825 cap: 2^24 gas). The 192 and 256
///         sets hash with SHA-512, which the EVM has no precompile for, and cost 26–52M gas:
///         they are correct and usable where the gas limit allows (`eth_call`, some L2s),
///         but not on mainnet today.
///
///         Semantics, as `IPQVerifier` requires: pure SLH-DSA (FIPS 205 Algorithm 24, not
///         HashSLH-DSA) with an EMPTY context string. Any malformed input — an unknown or
///         unsupported id, a wrong key or signature length — returns false; nothing reverts
///         on caller-supplied input. Unaudited.
contract SLHDSAVerifier is IPQVerifier {
    /// @inheritdoc IPQVerifier
    function verify(uint256 algorithm, bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (!supportsAlgorithm(algorithm)) return false;
        return SLHDSA.verify(algorithm - PQAlgorithms.SLH_DSA_SHA2_128S, publicKey, message, signature);
    }

    /// @inheritdoc IPQVerifier
    /// @dev The library numbers the sets 0–5 in the registry's order, 128s, 128f, 192s,
    ///      192f, 256s, 256f, so the library id is `algorithm - 0x0201`.
    function supportsAlgorithm(uint256 algorithm) public pure returns (bool) {
        return algorithm >= PQAlgorithms.SLH_DSA_SHA2_128S && algorithm <= PQAlgorithms.SLH_DSA_SHA2_256F;
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IPQVerifier).interfaceId || interfaceId == type(IERC165).interfaceId;
    }
}
