// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// Stands in for a call that costs more gas than one transaction may use (EIP-7825: 2^24), so the
/// launch script's gas checks can be seen to stop it. Used with vm.mockFunction: this code runs in
/// place of the real function. It returns an empty string (read as the address 0x20 by a caller
/// that wants an address).
contract SlowCall {
    fallback(bytes calldata) external returns (bytes memory) {
        uint256 stop = gasleft() - 17_000_000;
        while (gasleft() > stop) {}
        return abi.encode("");
    }
}
