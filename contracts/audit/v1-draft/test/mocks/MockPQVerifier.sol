// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";

/// TEST ONLY. Stands in for a real post-quantum verifier so the contracts can be tested before
/// ZKNox's Falcon verifier is wired in. A "signature" is a hash of the public key and message,
/// so anyone who knows the public key can make one. This is not a signature scheme.
contract MockPQVerifier is IPQVerifier {
    bytes32 public immutable domain;

    constructor(string memory name) {
        domain = keccak256(bytes(name));
    }

    /// 40 bytes, so the registry's known-answer test (which changes byte 1) changes the hash part.
    function sign(bytes memory publicKey, bytes memory message) public view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(domain, publicKey, message)), bytes8(0x5151515151515151));
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return keccak256(signature) == keccak256(sign(publicKey, message));
    }
}

/// TEST ONLY. Accepts everything; the registry must refuse it.
contract AlwaysTrueVerifier is IPQVerifier {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// TEST ONLY. Always reverts; the registry must treat it as "invalid", not crash.
contract RevertingVerifier is IPQVerifier {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        revert("broken");
    }
}
