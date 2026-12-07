// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";

/// TEST ONLY. Stands in for a real post-quantum verifier so the contracts can be tested without a
/// Falcon or SLH-DSA signer. A "signature" is a hash of the public key and message, so anyone who
/// knows the public key can make one. This is not a signature scheme.
contract MockPQVerifier is IPQVerifier {
    bytes32 public immutable domain;

    constructor(string memory name) {
        domain = keccak256(bytes(name));
    }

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

/// TEST ONLY. Accepts everything: a broken or backdoored verifier.
contract AlwaysTrueVerifier is IPQVerifier {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// TEST ONLY. Always reverts.
contract RevertingVerifier is IPQVerifier {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        revert("broken");
    }
}

/// TEST ONLY. Returns data that is not a clean `true`: 64 bytes, or the value 2.
contract OddReturnVerifier {
    uint256 public immutable mode;

    constructor(uint256 mode_) {
        mode = mode_;
    }

    fallback() external {
        uint256 m = mode;
        assembly {
            switch m
            case 0 {
                mstore(0, 1)
                mstore(32, 1)
                return(0, 64)
            }
            case 1 {
                mstore(0, 2)
                return(0, 32)
            }
            default { return(0, 0) }
        }
    }
}

/// TEST ONLY. Burns all the gas it is given.
contract GasBurnerVerifier {
    fallback() external {
        while (true) {}
    }
}
