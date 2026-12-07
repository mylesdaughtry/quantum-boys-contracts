// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice The part of the Quantum Boys Canary (../canary) that the Boys read.
interface IQuantumBoysCanary {
    /// @notice One bit per rung, rung 1 in the lowest bit, set once the rung has fallen.
    function fallenMask() external view returns (uint256);
}
