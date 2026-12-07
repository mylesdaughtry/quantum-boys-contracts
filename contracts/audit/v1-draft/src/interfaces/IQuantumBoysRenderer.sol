// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice Draws a Boy. Everything it needs is passed in, so it reads no state of its own.
interface IQuantumBoysRenderer {
    /// @param id         token id, 1..512
    /// @param seed       fixed at mint; picks the traits
    /// @param isSealed   true while the Boy sits in a Seal
    /// @param sealKey    the Seal's Falcon key hash (zero when not sealed); shapes the crystal
    /// @param fallenMask canary rungs that have fallen, rung 1 in the lowest bit
    function tokenURI(uint256 id, bytes32 seed, bool isSealed, bytes32 sealKey, uint256 fallenMask)
        external
        view
        returns (string memory);
}
