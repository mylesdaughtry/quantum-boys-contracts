// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice Storing the art file (art/build/art.bin) on chain: it is split into pieces of at most
///         CHUNK bytes, and each piece becomes the code of a data contract, after a 0x00 (STOP) so
///         the contract can't be called. QuantumBoysRenderer reads them with EXTCODECOPY.
library ArtData {
    /// The 24,576-byte code limit (EIP-170), less the STOP.
    uint256 internal constant CHUNK = 24_575;

    /// How many data contracts a file of `length` bytes needs.
    function count(uint256 length, uint256 size) internal pure returns (uint256) {
        return (length + size - 1) / size;
    }

    /// Piece `i` of `art`.
    function piece(bytes memory art, uint256 i, uint256 size) internal pure returns (bytes memory out) {
        uint256 pos = i * size;
        uint256 n = art.length - pos < size ? art.length - pos : size;
        out = new bytes(n);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(art, 0x20), pos), n)
        }
    }

    /// Creation code for a data contract whose code is 0x00 then `data`:
    ///   PUSH2 len+1, DUP1, PUSH1 10, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN, then the code.
    function initCode(bytes memory data) internal pure returns (bytes memory) {
        require(data.length <= CHUNK, "art piece too big for one contract");
        return abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
    }

    /// The code a data contract holding `data` has.
    function code(bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"00", data);
    }

    /// Makes the data contracts for `art`, in this contract's name (tests; the deploy script
    /// sends its own, one transaction each).
    function store(bytes memory art, uint256 size) internal returns (address[] memory chunks) {
        chunks = new address[](count(art.length, size));
        for (uint256 i; i < chunks.length; ++i) {
            bytes memory init = initCode(piece(art, i, size));
            address a;
            assembly ("memory-safe") {
                a := create(0, add(init, 0x20), mload(init))
            }
            require(a != address(0), "art piece: create failed");
            chunks[i] = a;
        }
    }
}
