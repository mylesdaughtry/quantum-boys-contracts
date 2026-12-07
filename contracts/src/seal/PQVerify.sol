// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title  PQVerify
/// @notice How every Quantum Boys contract checks a post-quantum signature.
///
///         - Keys never sign a bare 32-byte hash. They sign PREFIX followed by the digest, so a
///           wallet that signs raw hashes for some other app can't produce a Seal signature by
///           accident.
///         - The check fails closed. Only a verifier that returns exactly 32 bytes encoding `true`
///           counts as "valid". A revert, running out of gas, an address with no code, or short,
///           long or odd return data all count as "not valid". Return data is never copied, so a
///           verifier can't grief the caller with a huge reply.
library PQVerify {
    bytes internal constant PREFIX = "QuantumBoys/v2 signed digest:";

    function message(bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodePacked(PREFIX, digest);
    }

    function check(address verifier, bytes memory publicKey, bytes32 digest, bytes memory signature)
        internal
        view
        returns (bool)
    {
        return checkRaw(verifier, publicKey, message(digest), signature);
    }

    /// @dev Checks a signature on `message` as given, without the prefix. Only the registry uses it,
    ///      for canary proofs, where any message counts.
    function checkRaw(address verifier, bytes memory publicKey, bytes memory message_, bytes memory signature)
        internal
        view
        returns (bool ok)
    {
        bytes memory data = abi.encodeCall(IPQVerifier.verify, (publicKey, message_, signature));
        assembly ("memory-safe") {
            mstore(0, 0)
            let success := staticcall(gas(), verifier, add(data, 32), mload(data), 0, 32)
            ok := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
    }
}
