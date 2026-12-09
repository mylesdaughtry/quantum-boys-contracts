// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {PQVerify} from "./PQVerify.sol";

/// @title  Verifier registry: guarded by canaries, not people
/// @notice The list of post-quantum verifiers a Seal may use. It moves nobody: each Seal picks its
///         own verifiers and changes them only with its own signature. The registry only answers
///         "is this verifier trusted right now?". Nobody runs it: there is no owner, no council and
///         no vote.
///
///         Listing. The launch verifiers are trusted from deployment. Anyone can list another
///         verifier; it becomes usable TIMELOCK (30 days) later. Nobody is moved onto it: each
///         holder decides for their own Seal. New Seals start on launch verifiers only (see
///         SealFactory), so a listing alone reaches nobody.
///
///         Freezing, by proof. Every algorithm has canary keys: public keys made from a public
///         phrase, so nobody holds their private keys and nobody ever can (see canaryKey). An
///         honest signer can never sign for one. Anyone who shows a signature that a verifier
///         accepts under a canary key has proved that verifier broken (or the algorithm itself),
///         and freezes it, at once and for good. A frozen verifier authorizes nothing, not even as one
///         half of a both-keys action (audit run 3, QB-24); a Seal on it gets out with its other
///         key, the slow way (a recovery, or a main-key order). Freezing can't move anything.
///
///         What a canary can't catch (outside audit 1, OA-1; the owner's decision, 2026-12-07). A
///         canary key is uniformly random and has never signed anything, so only a forgery made
///         from nothing can be shown on one. A break that needs a real key or a real signature to
///         start from (a message the verifier doesn't fully bind, secrets one real signature
///         reveals being reused, recovering a Falcon key from its structure) works on holders'
///         keys but can't be shown here, so it freezes nothing. Against those the defence is each
///         Seal's own: a main-key order waits the wait its holder chose (3 to 30 days), in public,
///         and the backup key, on the other algorithm, can sound the alarm; a watcher holding the
///         holder's pre-signed alarm can do that for them. Nobody was given the power to freeze
///         without a canary proof: there is no council and no witness key.
///
///         Bounties. Anyone can add ETH to a verifier's bounty. Whoever freezes it gets that
///         verifier's bounty. A proof is committed first and revealed at least PROOF_DELAY blocks
///         later. Someone who copies it from the mempool must commit it under their own name and
///         then also wait PROOF_DELAY blocks, so they win only if the honest reveal is kept out of
///         that many blocks in a row (audit run 2, QB-14). Each verifier has its own bounty, so
///         listing a fake verifier and "breaking" it only pays out what was put on that fake
///         verifier. A proof against one verifier also works against any other verifier of the
///         same algorithm that has the same flaw: commit for each of them before revealing any.
///
///         The registry pins each verifier's code hash and refuses EIP-7702 delegated accounts,
///         whose code an ECDSA key can change. Canary keys use each algorithm's standard encoding
///         (the one the launch verifiers take); a verifier listed later should take the same, or
///         it can't be proved broken. To list a verifier so nobody can list its address first with
///         the wrong algorithm, deploy it and list it in one transaction.
contract VerifierRegistry {
    uint8 public constant FALCON_512 = 1;
    uint8 public constant SLH_DSA_SHA2_128S = 2;

    uint256 public constant TIMELOCK = 30 days;
    /// Blocks between committing a proof and revealing it (about 6.4 minutes).
    uint256 public constant PROOF_DELAY = 32;

    /// Falcon-512: q, and the public key in the compact NTT form FalconVerifier takes.
    uint256 internal constant FALCON_Q = 12289;
    uint256 internal constant FALCON_N = 512;
    bytes32 internal constant CANARY_TAG = keccak256("Quantum Boys Canary v1: post-quantum verifier canary keys");

    struct Entry {
        uint8 alg;
        bool frozen;
        bool launch; // listed at deployment
        uint64 activeAt; // 0: never listed
        bytes32 codehash;
    }

    mapping(address verifier => Entry) internal _entries;
    mapping(address verifier => uint256) public bountyOf;
    mapping(address claimant => uint256) public owed;
    mapping(bytes32 commitment => uint256 blockNumber) public commitments;

    event VerifierListed(address indexed verifier, uint8 indexed alg, uint256 activeAt, bool launch);
    event BountyAdded(address indexed verifier, address indexed from, uint256 amount);
    event ProofCommitted(bytes32 indexed commitment);
    event VerifierFrozen(address indexed verifier, uint256 canaryIndex, address indexed claimant, uint256 bounty);
    event BountyClaimed(address indexed claimant, uint256 amount);

    error LengthMismatch();
    error BadAlgorithm();
    error BadVerifier();
    error AlreadyListed();
    error NotListed();
    error Frozen();
    error NoCommitment();
    error TooSoon();
    error NotBroken();
    error NothingOwed();
    error PayFailed();

    /// @param launchVerifiers Trusted at once. Each one's algorithm is given in `launchAlgs`.
    constructor(uint8[] memory launchAlgs, address[] memory launchVerifiers) {
        if (launchAlgs.length != launchVerifiers.length) revert LengthMismatch();
        for (uint256 i; i < launchAlgs.length; ++i) {
            _list(launchVerifiers[i], launchAlgs[i], block.timestamp, true);
        }
    }

    // ------------------------------------------------------------------ listing

    /// @notice Anyone lists `verifier` for `alg`. Trusted from TIMELOCK from now, unless proved
    ///         broken first. Nobody is moved onto it.
    function list(address verifier, uint8 alg) external {
        _list(verifier, alg, block.timestamp + TIMELOCK, false);
    }

    // ------------------------------------------------------------------ bounties

    /// @notice Add to the bounty for proving `verifier` broken.
    function fund(address verifier) external payable {
        Entry memory e = _entries[verifier];
        if (e.activeAt == 0) revert NotListed();
        if (e.frozen) revert Frozen();
        bountyOf[verifier] += msg.value;
        emit BountyAdded(verifier, msg.sender, msg.value);
    }

    function claim() external {
        uint256 amount = owed[msg.sender];
        if (amount == 0) revert NothingOwed();
        owed[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert PayFailed();
        emit BountyClaimed(msg.sender, amount);
    }

    // ------------------------------------------------------------------ proofs

    /// @notice Step 1: commit to a proof without showing it.
    function commit(bytes32 commitment) external {
        if (commitments[commitment] == 0) {
            commitments[commitment] = block.number;
            emit ProofCommitted(commitment);
        }
    }

    function commitmentFor(
        address verifier,
        uint256 canaryIndex,
        bytes calldata message,
        bytes calldata signature,
        address claimant
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(verifier, canaryIndex, keccak256(message), keccak256(signature), claimant));
    }

    /// @notice Step 2, PROOF_DELAY blocks or more later: show that `verifier` accepts `signature` on `message`
    ///         under canary key number `canaryIndex` of its algorithm. Any message, any index. The
    ///         verifier is frozen for good and `claimant` is owed its bounty.
    function prove(
        address verifier,
        uint256 canaryIndex,
        bytes calldata message,
        bytes calldata signature,
        address claimant
    ) external {
        bytes32 c = commitmentFor(verifier, canaryIndex, message, signature, claimant);
        uint256 committedAt = commitments[c];
        if (committedAt == 0) revert NoCommitment();
        if (block.number < committedAt + PROOF_DELAY) revert TooSoon();
        Entry memory e = _entries[verifier];
        if (e.activeAt == 0) revert NotListed();
        if (e.frozen) revert Frozen();
        if (!PQVerify.checkRaw(verifier, canaryKey(e.alg, canaryIndex), message, signature)) revert NotBroken();

        delete commitments[c];
        _entries[verifier].frozen = true;
        uint256 bounty = bountyOf[verifier];
        bountyOf[verifier] = 0;
        owed[claimant] += bounty;
        emit VerifierFrozen(verifier, canaryIndex, claimant, bounty);
    }

    /// @notice Canary key number `index` for `alg`, in the algorithm's standard encoding. Every bit
    ///         comes from keccak256 of a fixed phrase, so it is a uniformly random public key
    ///         that nobody chose and nobody can sign for.
    ///           - Falcon-512: 512 coefficients, uniform mod q, in FalconVerifier's compact NTT
    ///             form (1024 bytes). The NTT is a bijection, so this is a uniform public key h.
    ///             Signing for it is the SIS problem Falcon's security rests on.
    ///           - SLH-DSA-SHA2-128s: PK.seed and PK.root, 32 random bytes. Signing for it needs a
    ///             SHA-256 preimage at the top of the hypertree.
    function canaryKey(uint8 alg, uint256 index) public pure returns (bytes memory key) {
        bytes32 seed = keccak256(abi.encode(CANARY_TAG, alg, index));
        if (alg == SLH_DSA_SHA2_128S) return abi.encodePacked(seed);
        if (alg != FALCON_512) revert BadAlgorithm();
        key = new bytes(1024);
        uint256 filled;
        uint256 counter;
        uint256 word;
        uint256 bits;
        while (filled < FALCON_N) {
            if (bits < 14) {
                word = uint256(keccak256(abi.encode(seed, counter++)));
                bits = 256;
            }
            uint256 v = word & 0x3fff; // 14 bits, kept if < q (rejection sampling: uniform mod q)
            word >>= 14;
            bits -= 14;
            if (v < FALCON_Q) {
                // coefficient j of 32-byte word w sits in bits 16j..16j+15 of that word
                uint256 w = filled / 16;
                uint256 j = filled % 16;
                uint256 at = w * 32 + 31 - 2 * j; // byte offset of the low byte (big-endian word)
                key[at] = bytes1(uint8(v));
                key[at - 1] = bytes1(uint8(v >> 8));
                ++filled;
            }
        }
    }

    // ------------------------------------------------------------------ views

    /// @notice True if `verifier` is listed, past its wait, not frozen, and its code is still the
    ///         code that was listed.
    function isTrusted(address verifier) public view returns (bool) {
        Entry memory e = _entries[verifier];
        return e.activeAt != 0 && block.timestamp >= e.activeAt && !e.frozen && verifier.codehash == e.codehash;
    }

    /// @notice True if `verifier` is trusted and checks `alg`.
    function isTrustedFor(address verifier, uint8 alg) external view returns (bool) {
        return _entries[verifier].alg == alg && isTrusted(verifier);
    }

    function algOf(address verifier) external view returns (uint8) {
        return _entries[verifier].alg;
    }

    function entry(address verifier) external view returns (Entry memory) {
        return _entries[verifier];
    }

    /// @notice True if `a` has code and is not an EIP-7702 delegated account (code 0xef0100...).
    function isPlainContract(address a) public view returns (bool) {
        if (a.code.length == 0) return false;
        bytes32 head;
        assembly ("memory-safe") {
            extcodecopy(a, 0, 0, 3)
            head := mload(0)
            mstore(0, 0)
        }
        return bytes3(head) != 0xef0100;
    }

    function _list(address verifier, uint8 alg, uint256 activeAt, bool launch) internal {
        if (alg != FALCON_512 && alg != SLH_DSA_SHA2_128S) revert BadAlgorithm();
        if (_entries[verifier].activeAt != 0) revert AlreadyListed();
        if (!isPlainContract(verifier)) revert BadVerifier();
        _entries[verifier] = Entry(alg, false, launch, uint64(activeAt), verifier.codehash);
        emit VerifierListed(verifier, alg, activeAt, launch);
    }
}
