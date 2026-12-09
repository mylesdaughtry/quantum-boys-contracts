// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {VerifierRegistry} from "./VerifierRegistry.sol";
import {PQVerify} from "./PQVerify.sol";

// The shortest and longest wait a holder may pick for main-key orders (Seal.orderDelay).
uint64 constant ORDER_DELAY_MIN = 3 days;
uint64 constant ORDER_DELAY_MAX = 30 days;

/// @title  Seal
/// @notice A wallet that only acts on a post-quantum signature. Sealing a Boy means moving it into
///         its owner's Seal; anything else held in the Seal gets the same protection.
///
///         Two keys, each a pair (verifier, hash of the public key). The full public key arrives
///         with each signature.
///           - Main key (Falcon-512 at creation), for everyday use.
///           - Backup key (SLH-DSA-SHA2-128s, hash-based, so a different family from Falcon),
///             kept offline. It can replace the main key after RECOVERY_DELAY.
///
///         The box. An order signed by the main key alone never runs at once: `queue` holds it for
///         the Seal's own wait (`orderDelay`), then anyone can `run` it. The holder picks the wait
///         when the Seal is made, anything from 3 to 30 days, and can change it with a signed action
///         (setOrderDelay): a short wait to trade often, a long one for storage. While it waits:
///           - the main key can tear it up (`cancelOrder`), to undo a mistake;
///           - the backup key can sound the alarm (`lockdown`): every waiting order dies, every
///             listing and outstanding signature dies (the epoch goes up), and the main key can do
///             nothing until a recovery replaces it or both keys lift the lockdown;
///           - if someone proves the main key's verifier broken (it is frozen), nothing waiting
///             can ever run.
///         Both keys together (`executeWithBoth`) skip the box: forging that takes both keys.
///         They count their own actions (`bothNonce`), so nothing the main key alone does can void
///         an action both keys signed (outside audit 2, finding 1). The two keys are always two
///         different keys: every key change keeps it so, as the factory does at creation (finding 3).
///
///         Who wins a disagreement: both keys beat one key. With one key each, the backup key wins
///         (lockdown, then a recovery the main key can't cancel), slowly. The alarm sounds once and
///         stays sounded until a recovery or both keys end it: sounding it again would only move
///         the epoch, which would void a both-keys answer signed in the meantime, so a stolen
///         backup key could block the owner's every answer (audit run 2, QB-6). Both keys' answer
///         to a stolen backup key is to replace it (setBackup), which also cancels its recovery and
///         ends its alarm. The main key is the one
///         in daily use and the likelier one to be stolen; the backup is kept offline.
///
///         Each Seal picks its own verifiers. The VerifierRegistry only says which verifiers are
///         trusted; it can never move a Seal onto a new one. A holder opts in with setMain.
///
///         If the main key's verifier is frozen (for example after a Falcon break), the main key
///         can no longer act alone. The way out is the backup key (startRecovery, onto any trusted
///         verifier, after RECOVERY_DELAY). If the backup key's verifier is frozen, the way out is
///         a main-key order through the box that replaces the backup key (setBackup). While exactly
///         one of the two verifiers is frozen, both keys together can't act at once
///         (executeWithBoth, ERC-1271): anyone could forge the frozen half, so the other key alone
///         would count as both (audit run 3, QB-24).
///
///         Every signed message is bound to this chain, this Seal and its key epoch. The epoch goes
///         up on every key change, so nothing signed under an earlier key works again, even if that
///         key comes back.
///
///         Anyone can submit a signed action, so a relayer can pay the gas. The owner can sign a
///         fee for the relayer, name the relayer, and set a gas floor.
///
///         Seals are minimal proxies made by SealFactory. There is no admin and no upgrade.
contract Seal is IERC1271, IERC721Receiver, IERC1155Receiver {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct Key {
        address verifier;
        bytes32 keyHash; // keccak256 of the public key bytes
    }

    /// How a signed action may be submitted.
    struct Terms {
        uint256 deadline; // last timestamp it can run
        uint256 relayerFee; // wei paid from the Seal to the submitter
        address relayer; // who may submit it; zero means anyone
        uint256 minGas; // each call starts with at least this much gas
    }

    struct Recovery {
        Key newMain;
        Key newBackup; // verifier zero: keep the current backup
        uint64 id;
        uint64 readyAt; // zero: nothing pending
    }

    /// A main-key order waiting in the box.
    struct Order {
        uint64 readyAt; // zero: no such order
        address queuedBy; // who submitted it; paid the relayer fee when it runs
    }

    uint256 public constant RECOVERY_DELAY = 7 days;
    uint64 public constant MIN_ORDER_DELAY = ORDER_DELAY_MIN;
    uint64 public constant MAX_ORDER_DELAY = ORDER_DELAY_MAX;
    /// Gas given to the relayer-fee payment. A payee that needs more (or refuses) just isn't paid.
    uint256 public constant FEE_GAS = 50_000;
    /// The most a CALL itself can cost before the callee starts: a cold account (2,600), sending
    /// value (9,000) and creating an account (25,000), with room for the few steps in between.
    uint256 internal constant CALL_COST = 40_000;

    bytes32 internal constant EXECUTE_TAG = keccak256("QuantumBoys/Seal/v2:execute");
    bytes32 internal constant EXECUTE_BOTH_TAG = keccak256("QuantumBoys/Seal/v2:execute-with-both");
    bytes32 internal constant ERC1271_TAG = keccak256("QuantumBoys/Seal/v2:erc1271");
    bytes32 internal constant RECOVER_TAG = keccak256("QuantumBoys/Seal/v2:recover");
    bytes32 internal constant CANCEL_TAG = keccak256("QuantumBoys/Seal/v2:cancel-recovery");
    bytes32 internal constant POSSESSION_TAG = keccak256("QuantumBoys/Seal/v2:possession");
    bytes32 internal constant CANCEL_ORDER_TAG = keccak256("QuantumBoys/Seal/v2:cancel-order");
    bytes32 internal constant LOCKDOWN_TAG = keccak256("QuantumBoys/Seal/v2:lockdown");
    bytes32 internal constant EXECUTING_SLOT = keccak256("QuantumBoys/Seal/v2:executing"); // transient

    VerifierRegistry public immutable registry;
    address public immutable factory;

    Key public main;
    Key public backup;
    uint64 public epoch;
    uint64 public recoveryId; // id the next recovery request will get
    bool public lockedDown; // the backup key sounded the alarm; see locked()
    /// How long a main-key order waits in the box. Chosen when the Seal is made; changed only by
    /// a signed action (setOrderDelay). A change doesn't move orders already waiting.
    uint64 public orderDelay;
    uint256 public nonce; // one per main-key order; spent when it is queued
    /// One per both-keys action; spent when it runs. Kept apart from `nonce` so the main key alone
    /// can't void a both-keys action by queueing an order first (outside audit 2, finding 1).
    uint256 public bothNonce;
    /// How many signed actions have run. It goes up before each one's calls, so QuantumBoys can
    /// tie an approval to the one action that gave it.
    uint256 public runs;
    Recovery internal _recovery;
    mapping(bytes32 order => Order) internal _orders;

    event Initialized(Key main, Key backup);
    event Executed(uint256 indexed nonce, address indexed relayer, uint256 fee, bytes32 callsHash);
    event OrderQueued(bytes32 indexed order, uint256 indexed nonce, uint256 readyAt, address queuedBy);
    event OrderCancelled(bytes32 indexed order);
    event LockedDown(uint64 indexed epoch);
    event LockdownEnded();
    event OrderDelayChanged(uint64 orderDelay);
    event MainKeyChanged(uint64 indexed epoch, Key main);
    event BackupKeyChanged(uint64 indexed epoch, Key backup);
    event RecoveryStarted(uint64 indexed id, Key newMain, Key newBackup, uint256 readyAt);
    event RecoveryCancelled(uint64 indexed id);
    event RecoveryFinished(uint64 indexed id);

    error NotFactory();
    error AlreadyInitialized();
    error NotSelf();
    error Expired();
    error WrongRelayer();
    error NotEnoughGas();
    error Untrusted();
    error BadKey();
    error BadSignature();
    error CallFailed(uint256 index, bytes reason);
    error FeeFailed();
    error NoRecovery();
    error RecoveryNotReady();
    error NoOrder();
    error OrderNotReady();
    error Locked();
    error AlreadyLocked();
    error Busy();
    error BadDelay();

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    constructor(VerifierRegistry registry_, address factory_) {
        registry = registry_;
        factory = factory_;
        main.keyHash = bytes32(uint256(1)); // the implementation itself can never be set up or used
    }

    function initialize(Key calldata main_, Key calldata backup_, uint64 orderDelay_) external {
        if (msg.sender != factory) revert NotFactory();
        if (main.keyHash != 0) revert AlreadyInitialized();
        main = main_;
        backup = backup_;
        emit Initialized(main_, backup_);
        _setOrderDelay(orderDelay_);
    }

    // ------------------------------------------------------------------ actions

    /// @notice Puts an order the main key signed (executeDigest(calls, terms, nonce)) in the box.
    ///         It can run orderDelay later. Its id is that digest. The signer should set
    ///         terms.deadline past the wait: it is checked now and again when the order runs.
    function queue(Call[] calldata calls, Terms calldata terms, bytes calldata publicKey, bytes calldata signature)
        external
        returns (bytes32 order)
    {
        _checkTerms(terms);
        if (locked()) revert Locked();
        if (!registry.isTrusted(main.verifier)) revert Untrusted();
        uint256 n = nonce;
        order = executeDigest(calls, terms, n);
        if (!_check(main, publicKey, order, signature)) revert BadSignature();
        nonce = n + 1;
        uint64 readyAt = uint64(block.timestamp + orderDelay);
        _orders[order] = Order(readyAt, msg.sender);
        emit OrderQueued(order, n, readyAt, msg.sender);
    }

    /// @notice Anyone runs a waiting order once its time has come. Refused if it was torn up, if
    ///         a key changed or the alarm sounded since (the epoch is in its id), during a
    ///         lockdown, or if the main key's verifier is no longer trusted.
    function run(Call[] calldata calls, Terms calldata terms, uint256 nonce_) external returns (bytes[] memory) {
        bytes32 order = executeDigest(calls, terms, nonce_);
        Order memory o = _orders[order];
        if (o.readyAt == 0) revert NoOrder();
        if (block.timestamp < o.readyAt) revert OrderNotReady();
        if (block.timestamp > terms.deadline) revert Expired();
        if (locked()) revert Locked();
        if (!registry.isTrusted(main.verifier)) revert Untrusted();
        delete _orders[order];
        return _run(calls, terms, nonce_, o.queuedBy);
    }

    /// @notice The main key tears up one waiting order, to undo a mistake.
    function cancelOrder(bytes32 order, bytes calldata publicKey, bytes calldata signature) external {
        if (_orders[order].readyAt == 0) revert NoOrder();
        if (!registry.isTrusted(main.verifier)) revert Untrusted();
        if (!_check(main, publicKey, cancelOrderDigest(order), signature)) revert BadSignature();
        delete _orders[order];
        emit OrderCancelled(order);
    }

    function cancelOrderDigest(bytes32 order) public view returns (bytes32) {
        return keccak256(abi.encode(CANCEL_ORDER_TAG, block.chainid, address(this), epoch, order));
    }

    /// @notice The backup key sounds the alarm: the main key is in the wrong hands. Every waiting
    ///         order, every listing and every outstanding signature dies (the epoch goes up), and
    ///         the main key can do nothing (not even cancel a recovery) until a recovery replaces
    ///         it or both keys call endLockdown. A recovery requested before the alarm is cancelled
    ///         too: it was signed before the backup key said the main key is in the wrong hands, and
    ///         could name that key (outside audit 2, finding 2). The backup key starts a new one.
    ///         Needs the backup key's verifier to be trusted. Refused while the alarm is already
    ///         sounded (see "Who wins a disagreement").
    function lockdown(bytes calldata backupPublicKey, bytes calldata backupSignature) external {
        if (!registry.isTrusted(backup.verifier)) revert Untrusted();
        if (lockedDown) revert AlreadyLocked();
        if (!_check(backup, backupPublicKey, lockdownDigest(), backupSignature)) revert BadSignature();
        lockedDown = true;
        _clearRecovery();
        uint64 e = epoch + 1;
        epoch = e;
        emit LockedDown(e);
    }

    function lockdownDigest() public view returns (bytes32) {
        return keccak256(abi.encode(LOCKDOWN_TAG, block.chainid, address(this), epoch));
    }

    /// @notice Both keys lift a lockdown (a signed action through executeWithBoth).
    function endLockdown() external onlySelf {
        lockedDown = false;
        emit LockdownEnded();
    }

    /// @notice True while a lockdown holds. It only holds while the backup key's verifier is
    ///         trusted, so alarms forged on a verifier since proved broken stop counting. A new main
    ///         or backup key ends it for good, so such an alarm can't come back when the holder
    ///         moves the backup key to a sound verifier (outside audit 1, OA-3).
    function locked() public view returns (bool) {
        return lockedDown && registry.isTrusted(backup.verifier);
    }

    function orders(bytes32 id) external view returns (Order memory) {
        return _orders[id];
    }

    /// @notice Runs `calls` if both keys signed executeWithBothDigest(calls, terms, bothNonce).
    ///         Both verifiers must be trusted: once one is frozen, anyone can forge its half, and
    ///         one stolen key would act at once (audit run 3, QB-24). The holder then leaves the
    ///         slow way: the backup key's recovery if the main verifier is frozen, a main-key order
    ///         (setBackup) if the backup's is. Only if both are frozen and the keys use different
    ///         algorithms does it still run, as the one way out left (see _bothKeysAllowed).
    ///         It skips the box and works during a lockdown.
    function executeWithBoth(
        Call[] calldata calls,
        Terms calldata terms,
        bytes calldata publicKey,
        bytes calldata signature,
        bytes calldata backupPublicKey,
        bytes calldata backupSignature
    ) external returns (bytes[] memory) {
        _checkTerms(terms);
        if (!_bothKeysAllowed()) revert Untrusted();
        uint256 n = bothNonce;
        bytes32 digest = executeWithBothDigest(calls, terms, n);
        if (!_check(main, publicKey, digest, signature) || !_check(backup, backupPublicKey, digest, backupSignature)) {
            revert BadSignature();
        }
        bothNonce = n + 1; // spent before any call, so a call can't replay this action
        return _run(calls, terms, n, msg.sender);
    }

    function executeDigest(Call[] calldata calls, Terms calldata terms, uint256 nonce_)
        public
        view
        returns (bytes32)
    {
        return _executeDigest(EXECUTE_TAG, calls, terms, nonce_);
    }

    function executeWithBothDigest(Call[] calldata calls, Terms calldata terms, uint256 nonce_)
        public
        view
        returns (bytes32)
    {
        return _executeDigest(EXECUTE_BOTH_TAG, calls, terms, nonce_);
    }

    /// @notice True while this Seal is running a signed action. QuantumBoys honours approvals a Seal
    ///         gives only while this is true, so an approval can never outlive the action.
    function executing() public view returns (bool on) {
        bytes32 slot = EXECUTING_SLOT;
        assembly ("memory-safe") {
            on := tload(slot)
        }
    }

    /// @notice ERC-1271. `signature` is abi.encode(mainPublicKey, mainSignature, backupPublicKey,
    ///         backupSignature), both over erc1271Digest(hash). Both keys, because a signature
    ///         another contract accepts (a token permit, an off-chain order) acts at once and would
    ///         otherwise be a way around the box. Same registry rule as executeWithBoth.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (!_bothKeysAllowed()) return 0xffffffff;
        (bytes memory pk, bytes memory sig, bytes memory bpk, bytes memory bsig) =
            abi.decode(signature, (bytes, bytes, bytes, bytes));
        if (keccak256(pk) != main.keyHash || keccak256(bpk) != backup.keyHash) return 0xffffffff;
        bytes32 digest = erc1271Digest(hash);
        return PQVerify.check(main.verifier, pk, digest, sig) && PQVerify.check(backup.verifier, bpk, digest, bsig)
            ? IERC1271.isValidSignature.selector
            : bytes4(0xffffffff);
    }

    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(ERC1271_TAG, block.chainid, address(this), epoch, hash));
    }

    /// @notice True while the main key's verifier is trusted, so its signature is what moves
    ///         things. QuantumBoys draws a Boy as sealed only then.
    function isProtected() external view returns (bool) {
        return registry.isTrusted(main.verifier);
    }

    // ------------------------------------------------------------------ key management (signed actions)

    /// @notice Change the main key, its verifier, or both: rotate the key, or opt in to another
    ///         trusted verifier (a cheaper one, or a precompile). The new key must sign
    ///         possessionDigest(newMain) through the new verifier, so a typo or an incompatible
    ///         verifier can't lock the Seal. It can't be the backup key. Cancels any pending recovery.
    function setMain(Key calldata newMain, bytes calldata publicKey, bytes calldata possessionSignature)
        external
        onlySelf
    {
        if (!registry.isTrusted(newMain.verifier)) revert Untrusted();
        _requireTwoKeys(newMain.keyHash, backup.keyHash);
        _requirePossession(newMain, publicKey, possessionSignature);
        _setMain(newMain);
        _clearRecovery();
    }

    /// @notice Change the backup key. It must be SLH-DSA on a trusted verifier and must prove
    ///         possession, and can't be the main key. Cancels any pending recovery and ends the
    ///         alarm, which is the answer to a stolen backup key. A main-key order can only get here
    ///         while no alarm holds.
    function setBackup(Key calldata newBackup, bytes calldata publicKey, bytes calldata possessionSignature)
        external
        onlySelf
    {
        _requireBackupVerifier(newBackup.verifier);
        _requireTwoKeys(main.keyHash, newBackup.keyHash);
        _requirePossession(newBackup, publicKey, possessionSignature);
        _setBackup(newBackup);
        _clearRecovery();
    }

    /// @notice Change how long main-key orders wait (MIN_ORDER_DELAY to MAX_ORDER_DELAY). Done by
    ///         a main-key order, the change itself waits the current wait, so a thief can't shorten
    ///         it quietly. Orders already waiting keep their time.
    function setOrderDelay(uint64 newDelay) external onlySelf {
        _setOrderDelay(newDelay);
    }

    function cancelRecovery() external onlySelf {
        _clearRecovery();
    }

    /// @notice Cancel recovery request `id` with a main-key signature that does not use the
    ///         nonce, so a watchtower can hold it in advance. It acts at once (it moves nothing).
    ///         Needs the main verifier to be trusted, and no lockdown.
    function cancelRecoveryWithSignature(uint64 id, bytes calldata publicKey, bytes calldata signature) external {
        if (_recovery.readyAt == 0 || _recovery.id != id) revert NoRecovery();
        if (locked()) revert Locked();
        if (!registry.isTrusted(main.verifier)) revert Untrusted();
        if (!_check(main, publicKey, cancelDigest(id), signature)) revert BadSignature();
        _clearRecovery();
    }

    function cancelDigest(uint64 id) public view returns (bytes32) {
        return keccak256(abi.encode(CANCEL_TAG, block.chainid, address(this), epoch, id));
    }

    // ------------------------------------------------------------------ recovery (backup key)

    /// @notice The backup key asks to replace the main key, and optionally itself, after
    ///         RECOVERY_DELAY. This is the way out when the main key is lost, or when its verifier
    ///         is frozen: `newMain` may use any trusted verifier, of any algorithm.
    ///         A new request replaces a pending one and restarts the clock. The new main key can't
    ///         be the backup key the Seal will have (the new one if given, else the current one).
    function startRecovery(
        Key calldata newMain,
        Key calldata newBackup,
        bytes calldata backupPublicKey,
        bytes calldata backupSignature
    ) external {
        if (!registry.isTrusted(backup.verifier)) revert Untrusted();
        if (newMain.keyHash == 0 || !registry.isTrusted(newMain.verifier)) revert BadKey();
        if (newBackup.verifier != address(0)) {
            if (newBackup.keyHash == 0) revert BadKey();
            _requireBackupVerifier(newBackup.verifier);
        }
        // Checked here only: the backup key can't change while a request waits (setBackup cancels it).
        _requireTwoKeys(newMain.keyHash, newBackup.verifier != address(0) ? newBackup.keyHash : backup.keyHash);
        uint64 id = recoveryId;
        if (!_check(backup, backupPublicKey, recoveryDigest(newMain, newBackup, id), backupSignature)) {
            revert BadSignature();
        }
        recoveryId = id + 1;
        _clearRecovery();
        uint64 readyAt = uint64(block.timestamp + RECOVERY_DELAY);
        _recovery = Recovery(newMain, newBackup, id, readyAt);
        emit RecoveryStarted(id, newMain, newBackup, readyAt);
    }

    function recoveryDigest(Key calldata newMain, Key calldata newBackup, uint64 id) public view returns (bytes32) {
        return keccak256(abi.encode(RECOVER_TAG, block.chainid, address(this), epoch, id, newMain, newBackup));
    }

    /// @notice After the delay, anyone can finish the recovery by showing the new key(s) and their
    ///         proofs of possession. Leave the backup arguments empty if the backup isn't changing.
    ///         The backup key's verifier, which approved the request, must still be trusted: if
    ///         someone proves it broken during the wait (it accepts forgeries), every request it
    ///         approved dies, including ones a forger started.
    function finishRecovery(
        bytes calldata mainPublicKey,
        bytes calldata mainPossession,
        bytes calldata backupPublicKey,
        bytes calldata backupPossession
    ) external {
        Recovery memory r = _recovery;
        if (r.readyAt == 0) revert NoRecovery();
        if (block.timestamp < r.readyAt) revert RecoveryNotReady();
        if (!registry.isTrusted(backup.verifier)) revert Untrusted(); // the backup can't change while pending
        if (!registry.isTrusted(r.newMain.verifier)) revert Untrusted();
        _requirePossession(r.newMain, mainPublicKey, mainPossession);
        bool newBackup = r.newBackup.verifier != address(0);
        if (newBackup) {
            _requireBackupVerifier(r.newBackup.verifier);
            _requirePossession(r.newBackup, backupPublicKey, backupPossession);
        }
        delete _recovery;
        _setMain(r.newMain);
        if (newBackup) _setBackup(r.newBackup);
        emit RecoveryFinished(r.id);
    }

    function pendingRecovery() external view returns (Recovery memory) {
        return _recovery;
    }

    /// @notice What a key signs to prove it is held, before it becomes this Seal's main or backup key.
    function possessionDigest(Key calldata key) public view returns (bytes32) {
        return _possessionDigest(key);
    }

    // ------------------------------------------------------------------ internals

    function _checkTerms(Terms calldata terms) internal view {
        if (block.timestamp > terms.deadline) revert Expired();
        if (terms.relayer != address(0) && msg.sender != terms.relayer) revert WrongRelayer();
    }

    /// Whether both keys together may act at once (executeWithBoth, ERC-1271).
    ///   Both verifiers trusted: yes.
    ///   Exactly one frozen: no. Its half can be forged, so one stolen key would count as both and
    ///     skip the box and the alarm (audit run 3, QB-24). Each case keeps a slower way out:
    ///     main frozen, the backup key's recovery; backup frozen, a main-key order to setBackup.
    ///   Both frozen: only if the keys use different algorithms. No slower way out is left then
    ///     (orders need the main verifier, recovery the backup's), and refusing would trap
    ///     everything in the Seal for good; on one algorithm a single break forges both halves.
    function _bothKeysAllowed() internal view returns (bool) {
        address mv = main.verifier;
        address bv = backup.verifier;
        bool mainTrusted = registry.isTrusted(mv);
        bool backupTrusted = registry.isTrusted(bv);
        if (mainTrusted && backupTrusted) return true;
        if (mainTrusted || backupTrusted) return false;
        return registry.algOf(mv) != registry.algOf(bv);
    }

    /// @dev Runs a signed action whose nonce is already spent; `payee` gets the relayer fee.
    ///      One action at a time: an action's calls can't start another action of this Seal
    ///      (run or executeWithBoth), so an approval given during one action can't outlive it
    ///      inside an outer one (audit run 2, QB-15).
    function _run(Call[] calldata calls, Terms calldata terms, uint256 n, address payee)
        internal
        returns (bytes[] memory results)
    {
        if (executing()) revert Busy();
        runs += 1; // before any call: approvals from an earlier action stop matching

        _setExecuting(true);
        results = new bytes[](calls.length);
        uint256 minGas = terms.minGas;
        for (uint256 i; i < calls.length; ++i) {
            bytes memory data = calls[i].data; // copied first, so the check below is after its cost
            // Each call starts with at least minGas: whoever picks the gas limit (anyone, for run)
            // can't starve one call and still have the action count (outside audit 1, OA-2).
            // The callee gets at most 63/64 of what is left once the CALL itself is paid for.
            if (minGas != 0 && gasleft() < CALL_COST + minGas + minGas / 63 + 1) revert NotEnoughGas();
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(data);
            if (!ok) revert CallFailed(i, ret);
            results[i] = ret;
        }
        _setExecuting(false);

        // The fee goes to whoever queued the order (or submitted the both-keys action). A Seal that
        // can't afford it doesn't run. A payee that refuses it, or burns the gas, only loses it: it
        // can't stop someone else's order from running. Then the fee stays in the Seal.
        uint256 fee = terms.relayerFee;
        if (fee != 0) {
            if (address(this).balance < fee) revert FeeFailed();
            (bool paid,) = payee.call{value: fee, gas: FEE_GAS}("");
            if (!paid) fee = 0;
        }
        emit Executed(n, payee, fee, keccak256(abi.encode(calls)));
    }

    function _executeDigest(bytes32 tag, Call[] calldata calls, Terms calldata terms, uint256 nonce_)
        internal
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(tag, block.chainid, address(this), epoch, nonce_, keccak256(abi.encode(calls)), terms));
    }

    function _possessionDigest(Key memory key) internal view returns (bytes32) {
        return keccak256(abi.encode(POSSESSION_TAG, block.chainid, address(this), epoch, key));
    }

    function _check(Key storage key, bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        return keccak256(publicKey) == key.keyHash && PQVerify.check(key.verifier, publicKey, digest, signature);
    }

    function _requirePossession(Key memory key, bytes calldata publicKey, bytes calldata signature) internal view {
        if (key.keyHash == 0 || keccak256(publicKey) != key.keyHash) revert BadKey();
        if (!PQVerify.check(key.verifier, publicKey, _possessionDigest(key), signature)) revert BadSignature();
    }

    /// The main and backup key must be two different keys, or one signature would count as both
    /// (executeWithBoth, isValidSignature). SealFactory checks the same at creation.
    function _requireTwoKeys(bytes32 mainHash, bytes32 backupHash) internal pure {
        if (mainHash == backupHash) revert BadKey();
    }

    function _requireBackupVerifier(address verifier) internal view {
        if (!registry.isTrustedFor(verifier, registry.SLH_DSA_SHA2_128S())) revert Untrusted();
    }

    function _setMain(Key memory newMain) internal {
        main = newMain;
        _clearLockdown(); // a new main key ends the alarm
        uint64 e = epoch + 1;
        epoch = e;
        emit MainKeyChanged(e, newMain);
    }

    function _setBackup(Key memory newBackup) internal {
        backup = newBackup;
        _clearLockdown(); // so does a new backup key: it never sounded that alarm
        uint64 e = epoch + 1;
        epoch = e;
        emit BackupKeyChanged(e, newBackup);
    }

    function _setOrderDelay(uint64 d) internal {
        if (d < MIN_ORDER_DELAY || d > MAX_ORDER_DELAY) revert BadDelay();
        orderDelay = d;
        emit OrderDelayChanged(d);
    }

    function _clearLockdown() internal {
        if (!lockedDown) return;
        lockedDown = false;
        emit LockdownEnded();
    }

    function _clearRecovery() internal {
        if (_recovery.readyAt == 0) return;
        uint64 id = _recovery.id;
        delete _recovery;
        emit RecoveryCancelled(id);
    }

    function _setExecuting(bool on) internal {
        bytes32 slot = EXECUTING_SLOT;
        assembly ("memory-safe") {
            tstore(slot, on)
        }
    }

    // ------------------------------------------------------------------ receiving

    receive() external payable {}

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC1155Receiver.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return IERC1155Receiver.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IERC1271).interfaceId
            || interfaceId == type(IERC721Receiver).interfaceId || interfaceId == type(IERC1155Receiver).interfaceId;
    }
}
