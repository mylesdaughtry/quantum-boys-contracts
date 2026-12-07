// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice A post-quantum signature verifier. Each algorithm gets an adapter of this shape, so a
///         software verifier (such as ZKNox's Falcon) can later be replaced by an Ethereum
///         precompile without changing anything that uses it.
interface IPQVerifier {
    /// @return True if `signature` is a valid signature of `message` under `publicKey`.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool);
}
