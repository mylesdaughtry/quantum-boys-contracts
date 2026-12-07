// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";
import {SLHDSA} from "SLHDSA/SLHDSA.sol";

/// @title  SLH-DSA-SHA2-128s verifier (FIPS 205), on SKALE's slhdsa-solidity
/// @notice Adapts SKALE Labs' SLH-DSA library (MIT, github.com/skalenetwork/slhdsa-solidity @
///         30b9d8b, vendored in ../vendor/slhdsa-solidity) to IPQVerifier, for one parameter set:
///         SLH-DSA-SHA2-128s, the backup-key algorithm. Only the library is compiled in, so this
///         contract has no storage and reads nothing from the chain. Its only calls are to the
///         SHA-256 precompile (address 0x02).
///
///         Semantics: pure SLH-DSA (FIPS 205 Algorithm 24, not HashSLH-DSA) with an empty context
///         string, so the signed bytes are 0x00 ‖ 0x00 ‖ message. That is what standard tools
///         produce by default (OpenSSL 3.5+: `openssl pkeyutl -sign -rawin`).
///
///         Encodings (FIPS 205 Table 2 and §9, the standard byte strings, nothing converted):
///           publicKey  32 bytes: PK.seed ‖ PK.root.
///           signature  7,856 bytes: R ‖ SIG_FORS ‖ SIG_HT. Every byte is hashed, so a signature
///                      has exactly one encoding.
///           message    any bytes.
///
///         Any other length returns false. Nothing reverts on caller-supplied input; the library
///         reverts only if a SHA-256 precompile call runs out of gas, and PQVerify treats a revert
///         as "not valid".
///
///         Cost: about 2M gas per verification. The library is unaudited (its README says so),
///         though it is checked here against NIST's ACVP vectors and against OpenSSL signatures.
contract SlhDsaVerifier is IPQVerifier {
    uint256 public constant PUBLIC_KEY_LENGTH = 32;
    uint256 public constant SIGNATURE_LENGTH = 7856;
    /// The library's id for SLH-DSA-SHA2-128s.
    uint256 internal constant SHA2_128S = 0;

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (publicKey.length != PUBLIC_KEY_LENGTH || signature.length != SIGNATURE_LENGTH) return false;
        return SLHDSA.verify(SHA2_128S, publicKey, message, signature);
    }
}
