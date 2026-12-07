// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice A post-quantum signature verifier. Each algorithm gets an adapter of this shape, so a
///         software verifier (such as ZKNox's Falcon) and a later Ethereum precompile look the same
///         to the Seals.
///
///         What a verifier should guarantee before anyone lists it (see audit/FINDINGS.md #5). The
///         registry can't check these; holders choose which verifiers to trust:
///           - one encoding per key and per signature, with exact lengths
///           - all key material comes from `publicKey`, never from the signature
///           - malformed input returns false; it never reverts and never returns odd data
///           - no storage, no environment reads, no calls except to a precompile, no proxy,
///             no EIP-7702 delegation
///           - public keys in the algorithm's standard encoding (the launch verifiers'), so the
///             registry's canary keys can prove it broken if it ever is
interface IPQVerifier {
    /// @return True if `signature` is a valid signature of `message` under `publicKey`.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool);
}
