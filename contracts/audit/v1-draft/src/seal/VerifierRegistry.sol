// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title  Verifier registry
/// @notice Points each post-quantum algorithm at its verifier. Seals look verifiers up here, so the
///         software Falcon verifier can be replaced by an Ethereum precompile (EIP-8052) later
///         without touching any Seal.
///
///         A replacement verifier must pass the algorithm's known-answer test: a stored valid
///         signature must verify, and copies with a changed message or a changed signature must
///         not. It then waits TIMELOCK before it takes over, which gives holders time to see it
///         and unseal if they object.
///
///         Only the governor can propose or cancel a replacement. The governor is set once by the
///         deployer and must be a contract controlled by post-quantum keys (for example a Seal),
///         never a plain wallet.
contract VerifierRegistry {
    uint8 public constant FALCON_512 = 1;
    uint8 public constant SLH_DSA = 2;
    uint8 public constant ML_DSA_87 = 3;

    uint256 public constant TIMELOCK = 30 days;

    struct KnownAnswer {
        bytes publicKey;
        bytes message;
        bytes signature;
    }

    struct Pending {
        address next;
        uint64 readyAt;
    }

    address public immutable deployer;
    address public governor;

    mapping(uint8 alg => address) public verifierOf;
    mapping(uint8 alg => Pending) public pending;
    mapping(uint8 alg => KnownAnswer) internal _knownAnswer;
    mapping(uint8 alg => KnownAnswer) internal _pendingKnownAnswer; // only for a new algorithm

    event GovernorSet(address governor);
    event VerifierProposed(uint8 indexed alg, address verifier, uint256 readyAt);
    event VerifierCancelled(uint8 indexed alg);
    event VerifierActivated(uint8 indexed alg, address verifier);

    error LengthMismatch();
    error BadAlgorithm();
    error DuplicateAlgorithm(uint8 alg);
    error FailedKnownAnswer(uint8 alg);
    error NotDeployer();
    error NotGovernor();
    error GovernorAlreadySet();
    error GovernorMustBeContract();
    error NothingPending();
    error TooEarly();

    modifier onlyGovernor() {
        if (msg.sender != governor || governor == address(0)) revert NotGovernor();
        _;
    }

    constructor(uint8[] memory algs, address[] memory verifiers, KnownAnswer[] memory knownAnswers) {
        if (algs.length != verifiers.length || algs.length != knownAnswers.length) revert LengthMismatch();
        deployer = msg.sender;
        for (uint256 i; i < algs.length; ++i) {
            uint8 alg = algs[i];
            if (alg == 0) revert BadAlgorithm();
            if (verifierOf[alg] != address(0)) revert DuplicateAlgorithm(alg);
            if (!_passes(verifiers[i], knownAnswers[i])) revert FailedKnownAnswer(alg);
            verifierOf[alg] = verifiers[i];
            _knownAnswer[alg] = knownAnswers[i];
            emit VerifierActivated(alg, verifiers[i]);
        }
    }

    /// @notice One-time setup. The governor must already exist as a contract.
    function setGovernor(address newGovernor) external {
        if (msg.sender != deployer) revert NotDeployer();
        if (governor != address(0)) revert GovernorAlreadySet();
        if (newGovernor.code.length == 0) revert GovernorMustBeContract();
        governor = newGovernor;
        emit GovernorSet(newGovernor);
    }

    /// @notice Propose a verifier for `alg`. For an algorithm that already has a verifier, the
    ///         stored known-answer test is used and `knownAnswerForNewAlg` is ignored.
    function propose(uint8 alg, address next, KnownAnswer calldata knownAnswerForNewAlg) external onlyGovernor {
        if (alg == 0 || next == address(0)) revert BadAlgorithm();
        KnownAnswer memory kat;
        if (verifierOf[alg] == address(0)) {
            kat = knownAnswerForNewAlg;
            _pendingKnownAnswer[alg] = knownAnswerForNewAlg;
        } else {
            kat = _knownAnswer[alg];
        }
        if (!_passes(next, kat)) revert FailedKnownAnswer(alg);
        uint64 readyAt = uint64(block.timestamp + TIMELOCK);
        pending[alg] = Pending(next, readyAt);
        emit VerifierProposed(alg, next, readyAt);
    }

    function cancel(uint8 alg) external onlyGovernor {
        if (pending[alg].next == address(0)) revert NothingPending();
        delete pending[alg];
        delete _pendingKnownAnswer[alg];
        emit VerifierCancelled(alg);
    }

    /// @notice Anyone can switch a proposal on once the timelock has passed. The known-answer
    ///         test runs again at that point.
    function activate(uint8 alg) external {
        Pending memory p = pending[alg];
        if (p.next == address(0)) revert NothingPending();
        if (block.timestamp < p.readyAt) revert TooEarly();
        bool isNew = verifierOf[alg] == address(0);
        KnownAnswer memory kat = isNew ? _pendingKnownAnswer[alg] : _knownAnswer[alg];
        if (!_passes(p.next, kat)) revert FailedKnownAnswer(alg);
        if (isNew) {
            _knownAnswer[alg] = kat;
            delete _pendingKnownAnswer[alg];
        }
        verifierOf[alg] = p.next;
        delete pending[alg];
        emit VerifierActivated(alg, p.next);
    }

    /// @notice Checks a signature with the current verifier for `alg`. Returns false, and never
    ///         reverts, if there is no verifier or the verifier fails.
    function verify(uint8 alg, bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        address v = verifierOf[alg];
        if (v == address(0)) return false;
        return _call(v, publicKey, message, signature);
    }

    function knownAnswer(uint8 alg) external view returns (KnownAnswer memory) {
        return _knownAnswer[alg];
    }

    /// @dev The valid answer must pass; a changed message and a changed signature must fail.
    ///      The signature is changed at byte 1, which is part of the salt, nonce or challenge in
    ///      Falcon, SLH-DSA and ML-DSA, so a correct verifier always rejects it. (Changing a
    ///      padding byte at the end might not.)
    function _passes(address v, KnownAnswer memory kat) internal view returns (bool) {
        if (v.code.length == 0 || kat.message.length == 0 || kat.signature.length < 2) return false;
        if (!_call(v, kat.publicKey, kat.message, kat.signature)) return false;
        bytes memory m = bytes.concat(kat.message);
        m[0] = m[0] ^ bytes1(0x01);
        bytes memory s = bytes.concat(kat.signature);
        s[1] = s[1] ^ bytes1(0x01);
        return !_call(v, kat.publicKey, m, kat.signature) && !_call(v, kat.publicKey, kat.message, s);
    }

    function _call(address v, bytes memory publicKey, bytes memory message, bytes memory signature)
        internal
        view
        returns (bool)
    {
        try IPQVerifier(v).verify(publicKey, message, signature) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
