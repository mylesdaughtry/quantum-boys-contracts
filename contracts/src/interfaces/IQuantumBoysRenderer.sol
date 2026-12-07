// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice Draws a Boy. Everything that changes is passed in; the art itself is fixed at deploy.
interface IQuantumBoysRenderer {
    /// @param id          token id, 1..512
    /// @param revealSeed  the collection's reveal seed: decides which Boy gets which of the art's
    ///                    512 combinations; zero until the reveal after the sale
    /// @param isSealed    true while the Boy sits in a Seal whose main verifier is trusted
    function tokenURI(uint256 id, bytes32 revealSeed, bool isSealed) external view returns (string memory);
}
