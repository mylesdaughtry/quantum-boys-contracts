// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

// Stateful (invariant) fuzzing of the whole Quantum Boys system: the NFT, the money split, the
// canary, Seals, the Seal factory and the verifier registry.
//
// To run: copy this file into contracts/test/invariants/ and run
//     forge test --match-path 'test/invariants/*'
// (imports are root-relative, so it compiles from any folder Forge builds). The main suite takes
// about 4 minutes. Runs and depth are set inline below; FOUNDRY_INVARIANT_* env vars do not
// override inline settings. Optional per-run coverage: add { access = "read-write", path = "./cov" }
// to fs_permissions and set QB_COVERAGE_FILE=cov/run.txt.
//
// Four test contracts share one handler (QBHandler):
//   QBInvariants          every promise that must hold. Approvals, counterfactual Seals and an
//                         honest governor are all switched on. Expected: all pass.
//   QBDesignInvariants    stricter readings of the promises that the current design does NOT keep.
//                         Expected: both fail (approved operators; counterfactual sealing events).
//   QBGovernorInvariants  a captured or careless governor proposing verifiers that pass the
//                         known-answer test. Expected: both fail after the 30-day timelock.
//   QBInvariantFindingsPoC deterministic unit tests for each failure above, plus a relayer
//                         gas-starvation case. Expected: all pass (each pass proves a weakness).
//
// fail-on-revert is on: the handler catches every revert it expects, so any other revert
// (in the handler or the system) fails the run.

import {Test, Vm} from "forge-std/Test.sol";
import {Base} from "test/Base.t.sol";
import {MockPQVerifier, AlwaysTrueVerifier} from "test/mocks/MockPQVerifier.sol";
import {QuantumBoys} from "src/QuantumBoys.sol";
import {QuantumBoysRenderer} from "src/QuantumBoysRenderer.sol";
import {Seal} from "src/seal/Seal.sol";
import {SealFactory} from "src/seal/SealFactory.sol";
import {VerifierRegistry} from "src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "src/interfaces/IPQVerifier.sol";
import {QuantumBoysCanary} from "canary/QuantumBoysCanary.sol";

/// Sends ETH to `to` without calling it (selfdestruct), like a miner reward or a forced send.
contract Forcer {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// What a captured governor would propose: defers to an honest verifier (so it passes any
/// known-answer test) but also accepts one magic signature for every key.
contract KatGamingVerifier is IPQVerifier {
    IPQVerifier public immutable inner;
    bytes32 public constant MAGIC = keccak256("captured governor");

    constructor(IPQVerifier inner_) {
        inner = inner_;
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        if (keccak256(s) == keccak256(abi.encodePacked(MAGIC))) return true;
        return inner.verify(pk, m, s);
    }
}

/// Accepts exactly the stored known answer and nothing else. It passes the known-answer test,
/// and once active no Seal (the governor's included) can sign anything again.
contract KatOnlyVerifier is IPQVerifier {
    bytes32 internal immutable h;

    constructor(bytes memory pk, bytes memory m, bytes memory s) {
        h = keccak256(abi.encode(pk, m, s));
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        return keccak256(abi.encode(pk, m, s)) == h;
    }
}

/// A target that swallows failures, like a best-effort multicall or a "fulfil what you can" order router.
contract BestEffortTarget {
    uint256 public done;

    function run(address t, bytes calldata d) external {
        (bool ok,) = t.call(d);
        if (ok) ++done;
    }
}

/// Stands in for heavy inner work (for example a Falcon check inside another Seal: 1.4M-3.8M gas).
contract GasBurner {
    function burn(uint256 n) external pure returns (bytes32 h) {
        for (uint256 i; i < n; ++i) {
            assembly {
                mstore(0, h)
                h := keccak256(0, 0x20)
            }
        }
    }
}

contract QBHandler is Test {
    enum Kind {
        NONE,
        MINT,
        EOA_TRANSFER,
        EXEC,
        OPERATOR,
        ATTACK,
        START_RECOVERY,
        FINISH_RECOVERY,
        CREATE,
        MONEY,
        CANARY,
        ACTIVATE,
        OTHER
    }

    uint256 public constant N = 6; // Seal slots. 0 is the governor. 4 and 5 reuse the Falcon keys of 0 and 1.
    uint8 internal constant FALCON = 1;
    uint8 internal constant SLH = 2;
    uint8 internal constant MLDSA = 3;

    bytes32 public constant V_MONEY = "money";
    bytes32 public constant V_SUPPLY = "supply";
    bytes32 public constant V_UNAUTH_EXIT = "unauthorized-exit";
    bytes32 public constant V_NON_EXEC_EXIT = "non-execute-exit";
    bytes32 public constant V_FORGERY = "forgery";
    bytes32 public constant V_NONCE = "nonce";
    bytes32 public constant V_KEY = "key-change";
    bytes32 public constant V_BACKUP = "backup-change";
    bytes32 public constant V_RECOVERY = "recovery";
    bytes32 public constant V_REGISTRY = "registry";
    bytes32 public constant V_LIVENESS = "liveness";
    bytes32 public constant V_1271 = "erc1271";
    bytes32 public constant V_HANDLER = "handler-model";

    bytes32 internal constant T_TRANSFER = keccak256("Transfer(address,address,uint256)");
    bytes32 internal constant T_SEALED = keccak256("Sealed(uint256,address)");
    bytes32 internal constant T_UNSEALED = keccak256("Unsealed(uint256,address)");
    bytes32 internal constant T_FUNDED = keccak256("CanaryFunded(uint256)");
    bytes32 internal constant T_CLOSED = keccak256("CanaryClosed(uint256)");
    bytes32 internal constant T_WITHDRAWN = keccak256("Withdrawn(uint256)");

    QuantumBoys public boys;
    SealFactory public factory;
    VerifierRegistry public registry;
    QuantumBoysCanary public canary;
    QuantumBoysRenderer public renderer;
    MockPQVerifier public falcon; // signs Falcon messages (domain "falcon")
    MockPQVerifier public mldsa; // signs ML-DSA messages, once the governor adds that algorithm
    mapping(uint8 alg => MockPQVerifier) public signerOf;
    uint256[5] internal canaryKey;

    bool public allowApprovals;
    bool public allowCounterfactual;
    bool public allowMaliciousGovernor;

    address[] public eoas;
    address public attacker;
    address[] internal relayers;
    bytes internal attackerPk = bytes("attacker falcon key");

    Seal[N] public seals;
    bool[N] public created;
    bytes[N] internal pk; // current Falcon public key
    bytes[N] internal oldPk; // previous Falcon key, for after-rotation replays
    uint8[N] internal bAlg;
    bytes[N] internal bPk;
    bytes[N] internal pendPk; // key a pending recovery would install
    bytes[N] internal lastExec; // calldata of the last successful execute
    bytes[N] internal createSig;
    bytes[N] internal initPk; // keys the Seal was created with (its address comes from these)
    bytes[N] internal initBPk;
    uint256 internal keyCounter;
    uint256 internal immutable realChainId = block.chainid; // via_ir may re-read block.chainid after vm.chainId

    // money ghosts
    uint256 public ghost_paid;
    uint256 public ghost_forcedBoys;
    uint256 public ghost_canaryFunded;
    uint256 public ghost_canaryClosed;
    uint256 public ghost_withdrawn;
    uint256 public ghost_canaryOtherIn;
    uint256 public ghost_canaryOut;

    // sealing ghost, built only from Sealed/Unsealed events
    mapping(uint256 id => bool) public sealedByEvents;

    // registry ghost
    mapping(uint8 alg => uint64) public ghost_readyAt;

    mapping(bytes32 => uint256) public violations;
    mapping(bytes32 => string) public firstViolation;
    mapping(bytes32 => uint256) public count;
    mapping(string => uint256) public okCount; // successful steps, by name (coverage)
    string[] public okNames;

    // context of the step being run
    Kind internal kind;
    uint256 internal actSlot;
    bool internal actRotates;
    bool internal actSetsBackup;
    bool internal actOwnerSigned;
    bool internal actApproved;
    uint8 internal actAlg;
    string internal actName;

    // pre-step snapshots
    bool[N] internal sCreated;
    uint256[N] internal sNonce;
    uint256[N] internal sRecNonce;
    bytes32[N] internal sKey;
    bytes32[N] internal sBackup;
    uint8[N] internal sBackupAlg;
    address[4] internal sVerifier;

    struct Deps {
        QuantumBoys boys;
        SealFactory factory;
        VerifierRegistry registry;
        QuantumBoysCanary canary;
        QuantumBoysRenderer renderer;
        MockPQVerifier falcon;
        MockPQVerifier slh;
    }

    constructor(Deps memory d, uint256[5] memory canaryKey_, bool approvals, bool counterfactual, bool malicious) {
        boys = d.boys;
        factory = d.factory;
        registry = d.registry;
        canary = d.canary;
        renderer = d.renderer;
        falcon = d.falcon;
        mldsa = new MockPQVerifier("ml-dsa");
        signerOf[SLH] = d.slh;
        signerOf[MLDSA] = mldsa;
        canaryKey = canaryKey_;
        allowApprovals = approvals;
        allowCounterfactual = counterfactual;
        allowMaliciousGovernor = malicious;

        eoas.push(makeAddr("inv-alice"));
        eoas.push(makeAddr("inv-bob"));
        eoas.push(makeAddr("inv-carol"));
        eoas.push(makeAddr("inv-dave"));
        attacker = makeAddr("inv-attacker");
        relayers.push(makeAddr("inv-relayer-1"));
        relayers.push(makeAddr("inv-relayer-2"));
        relayers.push(attacker);

        for (uint256 i; i < N; ++i) {
            pk[i] = abi.encodePacked("falcon-key-", uint8(i % 4));
            bPk[i] = abi.encodePacked("backup-key-", uint8(i));
            bAlg[i] = SLH;
            initPk[i] = pk[i];
            initBPk[i] = bPk[i];
            seals[i] = Seal(payable(factory.sealAddress(keccak256(pk[i]), SLH, keccak256(bPk[i]))));
        }
    }

    // ================================================================ helpers

    function _flag(bytes32 k, string memory why) internal {
        if (violations[k] == 0) firstViolation[k] = string.concat(why, " [step: ", actName, "]");
        ++violations[k];
    }

    function _one(address t, uint256 v, bytes memory d) internal pure returns (Seal.Call[] memory c) {
        c = new Seal.Call[](1);
        c[0] = Seal.Call(t, v, d);
    }

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function _pool(uint256 seed) internal view returns (address) {
        uint256 i = seed % (eoas.length + N);
        if (i < eoas.length) return eoas[i];
        uint256 slot = i - eoas.length;
        if (!created[slot] && !allowCounterfactual) return eoas[seed % eoas.length];
        return address(seals[slot]);
    }

    function _relayer(uint256 seed) internal view returns (address) {
        return relayers[seed % relayers.length];
    }

    function _isEoa(address a) internal view returns (bool) {
        for (uint256 i; i < eoas.length; ++i) {
            if (eoas[i] == a) return true;
        }
        return false;
    }

    function _slotOf(address a) internal view returns (uint256) {
        for (uint256 i; i < N; ++i) {
            if (address(seals[i]) == a) return i;
        }
        return type(uint256).max;
    }

    function _twin(uint256 s) internal pure returns (uint256) {
        if (s < 2) return s + 4;
        if (s >= 4) return s - 4;
        return s;
    }

    function _createdSlot(uint256 seed) internal view returns (uint256, bool) {
        for (uint256 k; k < N; ++k) {
            uint256 s = (seed % N + k) % N;
            if (created[s]) return (s, true);
        }
        return (0, false);
    }

    function _anyId(uint256 seed) internal view returns (uint256, bool) {
        uint256 m = boys.totalMinted();
        if (m == 0) return (0, false);
        return (1 + seed % m, true);
    }

    function _idOwnedBy(address who, uint256 seed) internal view returns (uint256, bool) {
        uint256 m = boys.totalMinted();
        if (m == 0 || boys.balanceOf(who) == 0) return (0, false);
        uint256 start = seed % m;
        for (uint256 k; k < m; ++k) {
            uint256 id = 1 + (start + k) % m;
            if (boys.ownerOf(id) == who) return (id, true);
        }
        return (0, false);
    }

    function _newKey(string memory tag) internal returns (bytes memory) {
        return abi.encodePacked(tag, ++keyCounter);
    }

    // ================================================================ step bookkeeping

    function _begin(Kind k, uint256 slot, string memory name) internal {
        kind = k;
        actSlot = slot;
        actRotates = false;
        actSetsBackup = false;
        actOwnerSigned = false;
        actApproved = false;
        actAlg = 0;
        actName = name;
        for (uint256 i; i < N; ++i) {
            sCreated[i] = created[i];
            if (!created[i]) continue;
            Seal s = seals[i];
            sNonce[i] = s.nonce();
            sRecNonce[i] = s.recoveryNonce();
            sKey[i] = s.keyHash();
            sBackup[i] = s.backupKeyHash();
            sBackupAlg[i] = s.backupAlg();
        }
        for (uint8 a = 1; a <= 3; ++a) {
            sVerifier[a] = registry.verifierOf(a);
        }
        vm.recordLogs();
    }

    function _end(bool success) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs(); // recorded even for reverted calls: drop them then
        if (success) {
            _process(logs);
            if (okCount[actName] == 0) okNames.push(actName);
            ++okCount[actName];
        }
        _checkStep();
        kind = Kind.NONE;
    }

    function _process(Vm.Log[] memory logs) internal {
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.emitter != address(boys) || l.topics.length == 0) continue;
            bytes32 t = l.topics[0];
            if (t == T_TRANSFER) {
                address from = address(uint160(uint256(l.topics[1])));
                address to = address(uint160(uint256(l.topics[2])));
                uint256 id = uint256(l.topics[3]);
                if (from != address(0) && factory.isSeal(from)) _checkExit(from, id);
                if (to == attacker) _flag(V_UNAUTH_EXIT, string.concat("Boy #", vm.toString(id), " reached the attacker"));
            } else if (t == T_SEALED) {
                sealedByEvents[uint256(l.topics[1])] = true;
            } else if (t == T_UNSEALED) {
                sealedByEvents[uint256(l.topics[1])] = false;
            } else if (t == T_FUNDED) {
                ghost_canaryFunded += abi.decode(l.data, (uint256));
            } else if (t == T_CLOSED) {
                ghost_canaryClosed += abi.decode(l.data, (uint256));
                if (canary.fallenMask() != 0xF) _flag(V_MONEY, "canary share sent to treasury while a rung stands");
            } else if (t == T_WITHDRAWN) {
                ghost_withdrawn += abi.decode(l.data, (uint256));
            }
        }
    }

    function _checkExit(address from, uint256 id) internal {
        bool viaExec = kind == Kind.EXEC && from == address(seals[actSlot]) && actOwnerSigned;
        bool viaOperator = kind == Kind.OPERATOR && actApproved;
        string memory what = string.concat("Boy #", vm.toString(id), " left Seal ", vm.toString(from));
        if (!viaExec && !viaOperator) _flag(V_UNAUTH_EXIT, string.concat(what, " without the owner's signature"));
        if (!viaExec) _flag(V_NON_EXEC_EXIT, string.concat(what, " without any Falcon-signed execute"));
    }

    function _checkStep() internal {
        for (uint256 i; i < N; ++i) {
            if (!created[i]) continue;
            Seal s = seals[i];
            if (!sCreated[i]) {
                if (s.keyHash() != keccak256(pk[i])) _flag(V_KEY, "new Seal has the wrong key");
                continue;
            }
            uint256 n = s.nonce();
            if (n < sNonce[i]) _flag(V_NONCE, "nonce went down");
            if (n > sNonce[i] && !(kind == Kind.EXEC && actSlot == i)) {
                _flag(V_NONCE, "nonce moved outside that Seal's execute");
            }
            if (n > sNonce[i] + 1) _flag(V_NONCE, "nonce jumped by more than one");
            uint256 rn = s.recoveryNonce();
            if (rn < sRecNonce[i]) _flag(V_NONCE, "recovery nonce went down");
            if (rn > sRecNonce[i] && !(kind == Kind.START_RECOVERY && actSlot == i)) {
                _flag(V_NONCE, "recovery nonce moved outside startRecovery");
            }
            if (s.keyHash() != sKey[i]) {
                bool okRotate = kind == Kind.EXEC && actSlot == i && actRotates;
                bool okRecover = kind == Kind.FINISH_RECOVERY && actSlot == i;
                if (!okRotate && !okRecover) _flag(V_KEY, "keyHash changed outside rotateKey/finishRecovery");
            }
            if (s.backupKeyHash() != sBackup[i] || s.backupAlg() != sBackupAlg[i]) {
                if (!(kind == Kind.EXEC && actSlot == i && actSetsBackup)) {
                    _flag(V_BACKUP, "backup changed outside setBackup");
                }
            }
        }
        for (uint8 a = 1; a <= 3; ++a) {
            address v = registry.verifierOf(a);
            if (v != sVerifier[a]) {
                if (!(kind == Kind.ACTIVATE && actAlg == a)) _flag(V_REGISTRY, "verifier changed outside activate");
                if (_now() < ghost_readyAt[a]) _flag(V_REGISTRY, "verifier changed before its timelock");
            }
        }
    }

    // ================================================================ execute

    function _sign(uint256 slot, Seal.Call[] memory calls, uint256 deadline, uint256 fee)
        internal
        view
        returns (bytes memory)
    {
        Seal s = seals[slot];
        return falcon.sign(pk[slot], abi.encodePacked(s.executeDigest(calls, deadline, fee, s.nonce())));
    }

    /// Owner-signed execute, submitted by a relayer.
    function _exec(
        uint256 slot,
        Seal.Call[] memory calls,
        uint256 fee,
        uint256 relayerSeed,
        bool rotates,
        bool setsBackup,
        string memory name
    ) internal returns (bool ok) {
        Seal s = seals[slot];
        if (fee != 0 && address(s).balance < fee) vm.deal(address(s), address(s).balance + fee);
        uint256 deadline = _now() + 1 hours;
        bytes memory cd =
            abi.encodeCall(Seal.execute, (calls, deadline, fee, pk[slot], _sign(slot, calls, deadline, fee)));
        address r = _relayer(relayerSeed);
        uint256 rBefore = r.balance;
        _begin(Kind.EXEC, slot, name);
        actOwnerSigned = true;
        actRotates = rotates;
        actSetsBackup = setsBackup;
        vm.prank(r);
        (ok,) = address(s).call(cd);
        _end(ok);
        if (ok) {
            lastExec[slot] = cd;
            if (r.balance != rBefore + fee) _flag(V_MONEY, "relayer was not paid the signed fee");
        }
    }

    // ================================================================ sale and transfers

    function bootstrap() external {
        uint256[4] memory initial = [uint256(0), 1, 2, 4];
        for (uint256 i; i < 4; ++i) {
            _create(initial[i], 0);
        }
        // a few Boys in every created Seal and every wallet, so attacks have targets from the start
        for (uint256 i; i < 4; ++i) {
            mint(i, eoas.length + initial[i], 3);
            mint(i, i, 2);
        }
    }

    function mint(uint256 minterSeed, uint256 toSeed, uint256 qty) public {
        ++count["mint"];
        uint256 left = boys.MAX_SUPPLY() - boys.totalMinted();
        address to = _pool(toSeed);
        address minter = eoas[minterSeed % eoas.length];
        qty = bound(qty, 1, 10);
        uint256 value = boys.PRICE() * qty;
        vm.deal(minter, minter.balance + value);
        _begin(Kind.MINT, 0, "mint");
        vm.prank(minter);
        try boys.mint{value: value}(to, qty) {
            _end(true);
            ghost_paid += value;
            if (qty > left) _flag(V_SUPPLY, "minted past MAX_SUPPLY");
        } catch {
            _end(false);
            if (qty <= left) _flag(V_LIVENESS, "valid mint reverted");
        }
    }

    /// Up to 100 Boys in one step, so runs reach the sellout.
    function mintBulk(uint256 toSeed, uint256 rounds) external {
        ++count["mintBulk"];
        rounds = bound(rounds, 1, 10);
        toSeed %= 1000;
        for (uint256 i; i < rounds; ++i) {
            uint256 left = boys.MAX_SUPPLY() - boys.totalMinted();
            if (left == 0) {
                mint(i, toSeed + i, 1); // must revert: sold out
                return;
            }
            mint(i, toSeed + i, left < 10 ? left : 10);
        }
    }

    function mintWrongPrice(uint256 toSeed, uint256 qty, uint256 delta, bool over) external {
        ++count["mintWrongPrice"];
        qty = bound(qty, 1, 10);
        delta = bound(delta, 1, 0.015 ether);
        uint256 value = over ? boys.PRICE() * qty + delta : boys.PRICE() * qty - delta;
        address minter = eoas[0];
        vm.deal(minter, minter.balance + value);
        _begin(Kind.MINT, 0, "mintWrongPrice");
        vm.prank(minter);
        try boys.mint{value: value}(_pool(toSeed), qty) {
            _end(true);
            ghost_paid += value;
            _flag(V_MONEY, "mint accepted a wrong payment");
        } catch {
            _end(false);
        }
    }

    function eoaTransfer(uint256 idSeed, uint256 toSeed, bool safe) external {
        ++count["eoaTransfer"];
        (uint256 id, bool ok) = _anyId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!_isEoa(owner)) return;
        address to = _pool(toSeed);
        _begin(Kind.EOA_TRANSFER, 0, "eoaTransfer");
        vm.prank(owner);
        bool s;
        if (safe) {
            try boys.safeTransferFrom(owner, to, id) {
                s = true;
            } catch {}
        } else {
            try boys.transferFrom(owner, to, id) {
                s = true;
            } catch {}
        }
        _end(s);
        if (!s) _flag(V_LIVENESS, "an EOA could not move its own Boy");
    }

    function sealTransfer(uint256 slotSeed, uint256 idSeed, uint256 toSeed, uint256 fee, uint256 rSeed, bool safe)
        external
    {
        ++count["sealTransfer"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        address s = address(seals[slot]);
        (uint256 id, bool has) = _idOwnedBy(s, idSeed);
        if (!has) return;
        address to = _pool(toSeed);
        bytes memory data = safe
            ? abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", s, to, id)
            : abi.encodeWithSignature("transferFrom(address,address,uint256)", s, to, id);
        bool done = _exec(slot, _one(address(boys), 0, data), bound(fee, 0, 0.01 ether), rSeed, false, false, "sealTransfer");
        if (!done) _flag(V_LIVENESS, "owner-signed transfer out of a Seal failed");
        else if (boys.ownerOf(id) != to) _flag(V_HANDLER, "transfer landed somewhere else");
    }

    /// A batch whose second call fails must undo the first.
    function sealBatchAtomic(uint256 slotSeed, uint256 idSeed, uint256 toSeed, uint256 rSeed) external {
        ++count["sealBatchAtomic"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        address s = address(seals[slot]);
        (uint256 id, bool has) = _idOwnedBy(s, idSeed);
        if (!has) return;
        Seal.Call[] memory c = new Seal.Call[](2);
        c[0] = Seal.Call(address(boys), 0, abi.encodeCall(boys.transferFrom, (s, _pool(toSeed), id)));
        c[1] = Seal.Call(address(boys), 0, abi.encodeCall(boys.transferFrom, (s, address(0), id)));
        bool done = _exec(slot, c, 0, rSeed, false, false, "sealBatchAtomic");
        if (done) _flag(V_FORGERY, "a batch with a failing call succeeded");
        if (boys.ownerOf(id) != s) _flag(V_UNAUTH_EXIT, "a reverted batch still moved a Boy");
    }

    function sealApprove(uint256 slotSeed, uint256 opSeed, uint256 idSeed, bool all, bool revoke, uint256 rSeed)
        external
    {
        ++count["sealApprove"];
        if (!allowApprovals) return;
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        address s = address(seals[slot]);
        address op = eoas[opSeed % eoas.length];
        bytes memory data;
        if (all) {
            data = abi.encodeCall(boys.setApprovalForAll, (op, !revoke));
        } else {
            (uint256 id, bool has) = _idOwnedBy(s, idSeed);
            if (!has) return;
            data = abi.encodeCall(boys.approve, (revoke ? address(0) : op, id));
        }
        _exec(slot, _one(address(boys), 0, data), 0, rSeed, false, false, "sealApprove");
    }

    function operatorMove(uint256 opSeed, uint256 idSeed, uint256 toSeed) external {
        ++count["operatorMove"];
        (uint256 id, bool ok) = _anyId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (!factory.isSeal(owner)) return;
        // prefer an operator the Seal actually approved; otherwise this is an unapproved attempt
        address op = eoas[opSeed % eoas.length];
        for (uint256 k; k < eoas.length; ++k) {
            address cand = eoas[(opSeed % eoas.length + k) % eoas.length];
            if (boys.isApprovedForAll(owner, cand) || boys.getApproved(id) == cand) {
                op = cand;
                break;
            }
        }
        bool approved = boys.isApprovedForAll(owner, op) || boys.getApproved(id) == op;
        address to = _pool(toSeed);
        _begin(Kind.OPERATOR, _slotOf(owner), "operatorMove");
        actApproved = approved;
        vm.prank(op);
        bool s;
        try boys.transferFrom(owner, to, id) {
            s = true;
        } catch {}
        _end(s);
        if (s && !approved) _flag(V_UNAUTH_EXIT, "unapproved operator moved a sealed Boy");
        if (!s && approved) _flag(V_LIVENESS, "approved operator could not move");
    }

    // ================================================================ attacks

    /// The attacker (an ordinary or quantum-capable EOA) goes straight at the NFT.
    function attackDirect(uint256 idSeed, uint8 mode) external {
        ++count["attackDirect"];
        (uint256 id, bool ok) = _anyId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        if (_isEoa(owner)) return; // stealing from EOAs needs their ECDSA key: out of scope
        _begin(Kind.ATTACK, _slotOf(owner), "attackDirect");
        vm.prank(attacker);
        bool s;
        if (mode % 3 == 0) {
            try boys.transferFrom(owner, attacker, id) {
                s = true;
            } catch {}
        } else if (mode % 3 == 1) {
            try boys.safeTransferFrom(owner, attacker, id) {
                s = true;
            } catch {}
        } else {
            try boys.approve(attacker, id) {
                s = true;
            } catch {}
        }
        _end(s);
        if (s) _flag(V_FORGERY, "attacker moved or approved a Boy it does not own");
    }

    /// Everything an attacker could submit to execute with signatures it might hold.
    function attackForge(uint256 slotSeed, uint256 idSeed, uint8 mode) external {
        ++count["attackForge"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        Seal.Call[] memory theft = _theft(slot, idSeed);
        uint256 deadline = _now() + 1 hours;
        uint256 fee;
        bytes memory usePk = pk[slot];
        bytes memory sig;
        bytes memory cd;
        address target = address(s);
        uint256 m = mode % 15;
        if (m == 0) {
            // attacker's own key
            usePk = attackerPk;
            sig = falcon.sign(attackerPk, abi.encodePacked(s.executeDigest(theft, deadline, 0, s.nonce())));
        } else if (m == 1) {
            // owner signed a harmless no-op; attacker swaps in theft
            sig = _sign(slot, new Seal.Call[](0), deadline, 0);
        } else if (m == 2) {
            // malicious dapp: owner signed an ERC-1271 message whose hash is the theft digest
            bytes32 hsh = s.executeDigest(theft, deadline, 0, s.nonce());
            sig = falcon.sign(pk[slot], abi.encodePacked(s.erc1271Digest(hsh)));
        } else if (m == 3) {
            sig = falcon.sign(pk[slot], abi.encodePacked(s.possessionDigest(keccak256(pk[slot]))));
        } else if (m == 4) {
            sig = createSig[slot];
        } else if (m == 5) {
            // owner's signature for the twin Seal (same Falcon key, different backup)
            uint256 t = _twin(slot);
            if (t == slot || !created[t]) return;
            sig = falcon.sign(pk[slot], abi.encodePacked(seals[t].executeDigest(theft, deadline, 0, seals[t].nonce())));
        } else if (m == 6) {
            if (s.nonce() == 0) return;
            sig = falcon.sign(pk[slot], abi.encodePacked(s.executeDigest(theft, deadline, 0, s.nonce() - 1)));
        } else if (m == 7) {
            // relayer raises the fee the owner signed
            Seal.Call[] memory none = new Seal.Call[](0);
            sig = _sign(slot, none, deadline, 0);
            vm.deal(address(s), address(s).balance + 0.5 ether);
            theft = none;
            fee = 0.5 ether;
        } else if (m == 8) {
            // expired action
            deadline = _now() - 1;
            sig = _sign(slot, theft, deadline, 0);
        } else if (m == 9) {
            if (oldPk[slot].length == 0) return;
            usePk = oldPk[slot];
            sig = falcon.sign(usePk, abi.encodePacked(s.executeDigest(theft, deadline, 0, s.nonce())));
        } else if (m == 10) {
            if (lastExec[slot].length == 0) return;
            cd = lastExec[slot];
        } else if (m == 11) {
            uint256 t = _twin(slot);
            if (t == slot || lastExec[t].length == 0) return;
            cd = lastExec[t]; // replay the twin's execute on this Seal
        } else if (m == 12) {
            // signature from another scheme (backup) over the right digest
            sig = signerOf[SLH].sign(pk[slot], abi.encodePacked(s.executeDigest(theft, deadline, 0, s.nonce())));
        } else if (m == 13) {
            // signed for another chain
            vm.chainId(realChainId + 1);
            sig = falcon.sign(pk[slot], abi.encodePacked(s.executeDigest(theft, deadline, 0, s.nonce())));
            vm.chainId(realChainId);
        } else {
            // magic signature: only a captured verifier accepts it
            sig = abi.encodePacked(keccak256("captured governor"));
        }
        if (cd.length == 0) cd = abi.encodeCall(Seal.execute, (theft, deadline, fee, usePk, sig));
        _begin(Kind.ATTACK, slot, string.concat("attackForge mode ", vm.toString(m)));
        vm.prank(attacker);
        (bool success,) = target.call(cd);
        _end(success);
        if (success) _flag(V_FORGERY, string.concat("forged execute accepted, mode ", vm.toString(m)));
    }

    function _theft(uint256 slot, uint256 seed) internal returns (Seal.Call[] memory) {
        Seal s = seals[slot];
        (uint256 id, bool has) = _idOwnedBy(address(s), seed);
        if (has && seed % 3 != 0) {
            return _one(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(s), attacker, id)));
        }
        if (seed % 2 == 0) {
            bytes memory poss = falcon.sign(attackerPk, abi.encodePacked(s.possessionDigest(keccak256(attackerPk))));
            return _one(address(s), 0, abi.encodeCall(Seal.rotateKey, (attackerPk, poss)));
        }
        return _one(address(s), 0, abi.encodeCall(Seal.setBackup, (SLH, keccak256(_newKey("attacker-backup")))));
    }

    // ================================================================ keys and recovery

    function rotateKey(uint256 slotSeed, uint256 rSeed, uint8 variant) external {
        ++count["rotateKey"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        bytes memory newPk = _newKey("falcon-rot-");
        bytes memory poss;
        uint256 v = variant % 4;
        if (v == 1) {
            // possession proof made for another key
            poss = falcon.sign(newPk, abi.encodePacked(s.possessionDigest(keccak256("other"))));
        } else if (v == 2 && created[_twin(slot)] && _twin(slot) != slot) {
            // possession proof made for the twin Seal
            poss = falcon.sign(newPk, abi.encodePacked(seals[_twin(slot)].possessionDigest(keccak256(newPk))));
        } else {
            v = 0;
            poss = falcon.sign(newPk, abi.encodePacked(s.possessionDigest(keccak256(newPk))));
        }
        bool done = _exec(
            slot, _one(address(s), 0, abi.encodeCall(Seal.rotateKey, (newPk, poss))), 0, rSeed, true, false, "rotateKey"
        );
        if (done && v != 0) _flag(V_KEY, "rotated to a key without a valid possession proof");
        if (!done && v == 0) _flag(V_LIVENESS, "valid key rotation failed");
        if (done) {
            oldPk[slot] = pk[slot];
            pk[slot] = newPk;
            pendPk[slot] = "";
        }
    }

    function setBackup(uint256 slotSeed, uint8 algSeed, uint256 rSeed) external {
        ++count["setBackup"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        uint8 alg = uint8(bound(algSeed, 0, 3));
        bytes memory newB = _newKey("backup-rot-");
        bool valid = alg != 0 && alg != FALCON && registry.verifierOf(alg) != address(0);
        bool done = _exec(
            slot,
            _one(address(s), 0, abi.encodeCall(Seal.setBackup, (alg, keccak256(newB)))),
            0,
            rSeed,
            false,
            true,
            "setBackup"
        );
        if (done && !valid) _flag(V_BACKUP, "unusable backup accepted");
        if (!done && valid) _flag(V_LIVENESS, "valid setBackup failed");
        if (done) {
            bAlg[slot] = alg;
            bPk[slot] = newB;
            pendPk[slot] = "";
        }
    }

    function cancelRecovery(uint256 slotSeed, uint256 rSeed) external {
        ++count["cancelRecovery"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        bool done =
            _exec(slot, _one(address(s), 0, abi.encodeCall(Seal.cancelRecovery, ())), 0, rSeed, false, false, "cancelRecovery");
        if (!done) _flag(V_LIVENESS, "cancelRecovery failed");
        else pendPk[slot] = "";
    }

    function startRecovery(uint256 slotSeed, uint8 variant) external {
        ++count["startRecovery"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        bytes memory newPk = _newKey("falcon-rec-");
        uint256 rn = s.recoveryNonce();
        bytes memory bpk = bPk[slot];
        uint256 v = variant % 4;
        if (v == 1) {
            if (rn == 0) v = 0;
            else rn -= 1; // replay an old recovery
        } else if (v == 2) {
            bpk = bytes("not the backup key");
        }
        bytes memory sig;
        if (v == 3) {
            // the Falcon key tries to act as the backup
            sig = falcon.sign(pk[slot], abi.encodePacked(s.recoveryDigest(keccak256(newPk), rn)));
            bpk = pk[slot];
        } else {
            sig = signerOf[bAlg[slot]].sign(bpk, abi.encodePacked(s.recoveryDigest(keccak256(newPk), rn)));
        }
        _begin(Kind.START_RECOVERY, slot, "startRecovery");
        (bool done,) = address(s).call(abi.encodeCall(Seal.startRecovery, (keccak256(newPk), bpk, sig)));
        _end(done);
        if (done && v != 0) _flag(V_FORGERY, string.concat("bad recovery accepted, variant ", vm.toString(v)));
        if (!done && v == 0) _flag(V_LIVENESS, "valid startRecovery failed");
        if (done) {
            pendPk[slot] = newPk;
            if (s.recoveryReadyAt() != _now() + 7 days) _flag(V_RECOVERY, "recovery delay is not 7 days");
        }
    }

    function finishRecovery(uint256 slotSeed, bool warpToReady, bool otherKey) external {
        ++count["finishRecovery"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        bytes memory p = pendPk[slot];
        bool expectOk = p.length != 0 && !otherKey;
        if (p.length == 0 || otherKey) p = _newKey("falcon-unannounced-");
        uint256 readyAt = s.recoveryReadyAt();
        if (warpToReady && expectOk && _now() < readyAt) vm.warp(readyAt);
        expectOk = expectOk && _now() >= readyAt;
        bytes memory poss = falcon.sign(p, abi.encodePacked(s.possessionDigest(keccak256(p))));
        _begin(Kind.FINISH_RECOVERY, slot, "finishRecovery");
        vm.prank(_relayer(slotSeed));
        (bool done,) = address(s).call(abi.encodeCall(Seal.finishRecovery, (p, poss)));
        _end(done);
        if (done && !expectOk) _flag(V_RECOVERY, "recovery finished early or with an unannounced key");
        if (!done && expectOk) _flag(V_LIVENESS, "ready recovery could not finish");
        if (done) {
            oldPk[slot] = pk[slot];
            pk[slot] = p;
            pendPk[slot] = "";
        }
    }

    function createSeal(uint256 slotSeed, uint256 rSeed) external {
        ++count["createSeal"];
        _create(slotSeed % N, rSeed);
    }

    function _create(uint256 slot, uint256 rSeed) internal {
        // the creation-time keys: for a Seal that exists, this is a duplicate attempt
        bytes memory k = initPk[slot];
        bytes32 bh = keccak256(initBPk[slot]);
        bytes32 d = factory.createDigest(keccak256(k), SLH, bh);
        bytes memory sig = falcon.sign(k, abi.encodePacked(d));
        bool expectOk = !created[slot];
        _begin(Kind.CREATE, slot, "createSeal");
        vm.prank(_relayer(rSeed));
        try factory.createSeal(k, SLH, bh, sig) returns (address a) {
            _end(true);
            if (!expectOk) _flag(V_FORGERY, "a Seal was created twice");
            if (a != address(seals[slot])) _flag(V_HANDLER, "Seal not at its predicted address");
            created[slot] = true;
            createSig[slot] = sig;
        } catch {
            _end(false);
            if (expectOk) _flag(V_LIVENESS, "valid createSeal failed");
        }
    }

    function ownerNoop(uint256 slotSeed, uint256 rSeed) external {
        ++count["ownerNoop"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        if (!_exec(slot, new Seal.Call[](0), 0, rSeed, false, false, "ownerNoop")) {
            _flag(V_LIVENESS, string.concat("owner could not use Seal ", vm.toString(slot)));
        }
    }

    function erc1271(uint256 slotSeed, bytes32 hsh) external {
        ++count["erc1271"];
        (uint256 slot, bool ok) = _createdSlot(slotSeed);
        if (!ok) return;
        Seal s = seals[slot];
        bytes memory sig = abi.encode(pk[slot], falcon.sign(pk[slot], abi.encodePacked(s.erc1271Digest(hsh))));
        actName = "erc1271";
        if (s.isValidSignature(hsh, sig) != 0x1626ba7e) _flag(V_LIVENESS, "owner's ERC-1271 signature rejected");
        if (s.isValidSignature(hsh ^ bytes32(uint256(1)), sig) == 0x1626ba7e) _flag(V_1271, "1271 sig valid for another hash");
        uint256 t = _twin(slot);
        if (t != slot && created[t] && seals[t].isValidSignature(hsh, sig) == 0x1626ba7e) {
            _flag(V_1271, "1271 sig valid on the twin Seal");
        }
        if (oldPk[slot].length != 0) {
            bytes memory old = abi.encode(oldPk[slot], falcon.sign(oldPk[slot], abi.encodePacked(s.erc1271Digest(hsh))));
            if (s.isValidSignature(hsh, old) == 0x1626ba7e) _flag(V_1271, "old key still signs after rotation");
        }
        // an execute signature presented as a 1271 signature
        bytes32 execD = s.executeDigest(new Seal.Call[](0), _now() + 1 hours, 0, s.nonce());
        bytes memory asExec = abi.encode(pk[slot], falcon.sign(pk[slot], abi.encodePacked(execD)));
        if (s.isValidSignature(execD, asExec) == 0x1626ba7e) _flag(V_1271, "execute signature accepted by 1271");
    }

    // ================================================================ money and canary

    function withdraw(uint256 gasSeed, bool limitGas, uint256 callerSeed) external {
        ++count["withdraw"];
        uint256 bal = address(boys).balance;
        uint256 owed = boys.canaryOwed();
        _begin(Kind.MONEY, 0, limitGas ? "withdraw(low gas)" : "withdraw");
        vm.prank(eoas[callerSeed % eoas.length]); // never prank as a Seal address: it would bump its nonce
        bool ok;
        if (limitGas) {
            (ok,) = address(boys).call{gas: bound(gasSeed, 25_000, 400_000)}(abi.encodeCall(boys.withdraw, ()));
        } else {
            (ok,) = address(boys).call(abi.encodeCall(boys.withdraw, ()));
        }
        _end(ok);
        if (!ok && !limitGas && bal > owed) _flag(V_LIVENESS, "withdraw reverted with money to send");
    }

    function fundCanary(uint256 gasSeed, bool limitGas) external {
        ++count["fundCanary"];
        _begin(Kind.MONEY, 0, limitGas ? "fundCanary(low gas)" : "fundCanary");
        bool ok;
        if (limitGas) {
            (ok,) = address(boys).call{gas: bound(gasSeed, 25_000, 400_000)}(abi.encodeCall(boys.fundCanary, ()));
        } else {
            (ok,) = address(boys).call(abi.encodeCall(boys.fundCanary, ()));
        }
        _end(ok);
        if (!ok && !limitGas) _flag(V_LIVENESS, "fundCanary reverted with full gas");
    }

    function breakRung(uint256 rungSeed) external {
        ++count["breakRung"];
        uint256 rung = 1 + rungSeed % 4;
        if (canary.isFallen(rung)) return;
        address claimant = makeAddr("inv-claimant");
        _begin(Kind.CANARY, 0, "breakRung");
        canary.commit(canary.commitmentFor(rung, canaryKey[rung], claimant));
        vm.roll(vm.getBlockNumber() + 1);
        canary.reveal(rung, canaryKey[rung], claimant);
        _end(true);
    }

    function payoutRung(uint256 rungSeed) external {
        ++count["payoutRung"];
        uint256 rung = 1 + rungSeed % 4;
        QuantumBoysCanary.Rung memory r = canary.rungInfo(rung);
        if (!r.fallen || r.paid) return;
        if (_now() < uint256(r.fellAt) + 7 days) vm.warp(uint256(r.fellAt) + 7 days);
        uint256 before = address(canary).balance;
        _begin(Kind.CANARY, 0, "payoutRung");
        canary.payout(rung);
        _end(true);
        ghost_canaryOut += before - address(canary).balance;
    }

    function donateCanary(uint256 amount, uint256 rungSeed, bool split) external {
        ++count["donateCanary"];
        amount = bound(amount, 1, 1 ether);
        address donor = eoas[1];
        vm.deal(donor, donor.balance + amount);
        _begin(Kind.CANARY, 0, "donateCanary");
        vm.prank(donor);
        bool ok;
        if (split) (ok,) = address(canary).call{value: amount}("");
        else (ok,) = address(canary).call{value: amount}(abi.encodeCall(canary.deposit, (1 + rungSeed % 4)));
        _end(ok);
        if (ok) ghost_canaryOtherIn += amount;
    }

    function forceEth(uint256 amount, bool toCanary) external {
        ++count["forceEth"];
        amount = bound(amount, 1, 1 ether);
        vm.deal(address(this), address(this).balance + amount);
        address payable to = toCanary ? payable(address(canary)) : payable(address(boys));
        new Forcer{value: amount}(to);
        if (toCanary) ghost_canaryOtherIn += amount;
        else ghost_forcedBoys += amount;
    }

    function warp(uint256 secs) external {
        ++count["warp"];
        vm.warp(_now() + bound(secs, 0, 40 days));
        vm.roll(vm.getBlockNumber() + 1);
    }

    function checkTokenURI(uint256 idSeed) external {
        ++count["checkTokenURI"];
        (uint256 id, bool ok) = _anyId(idSeed);
        if (!ok) return;
        address owner = boys.ownerOf(id);
        bool inSeal = factory.isSeal(owner);
        bytes32 key = inSeal ? Seal(payable(owner)).keyHash() : bytes32(0);
        string memory expected = renderer.tokenURI(id, boys.seedOf(id), inSeal, key, canary.fallenMask());
        actName = "checkTokenURI";
        try boys.tokenURI(id) returns (string memory got) {
            if (keccak256(bytes(got)) != keccak256(bytes(expected))) _flag(V_LIVENESS, "tokenURI does not match state");
        } catch {
            _flag(V_LIVENESS, "tokenURI reverted");
        }
    }

    // ================================================================ verifier registry (governor = Seal 0)

    function govPropose(uint8 algSeed, uint8 variant, uint256 rSeed) external {
        ++count["govPropose"];
        if (!created[0]) return;
        uint8 alg = uint8(1 + algSeed % 3);
        uint256 v = variant % (allowMaliciousGovernor ? 5 : 3);
        if (v >= 3) alg = FALCON;
        bool isNew = registry.verifierOf(alg) == address(0);
        address next;
        VerifierRegistry.KnownAnswer memory kat;
        string memory domain = alg == FALCON ? "falcon" : alg == SLH ? "slh-dsa" : "ml-dsa";
        if (isNew) {
            kat.publicKey = bytes("known-answer public key");
            kat.message = bytes("known-answer message");
            kat.signature = mldsa.sign(kat.publicKey, kat.message);
        }
        if (v == 0) {
            next = address(new MockPQVerifier(domain)); // honest upgrade, same scheme
        } else if (v == 1) {
            next = address(new AlwaysTrueVerifier());
        } else if (v == 2) {
            next = address(new MockPQVerifier("some other scheme"));
        } else if (v == 3) {
            if (isNew) return;
            next = address(new KatGamingVerifier(IPQVerifier(registry.verifierOf(alg))));
        } else {
            if (isNew) return;
            VerifierRegistry.KnownAnswer memory stored = registry.knownAnswer(alg);
            next = address(new KatOnlyVerifier(stored.publicKey, stored.message, stored.signature));
        }
        bool expectOk = v == 0 || v >= 3;
        bool done = _exec(
            0, _one(address(registry), 0, abi.encodeCall(registry.propose, (alg, next, kat))), 0, rSeed, false, false, "govPropose"
        );
        if (done && !expectOk) _flag(V_REGISTRY, "a verifier that fails its known answer was proposed");
        if (done) ghost_readyAt[alg] = uint64(_now() + 30 days);
        if (!done && expectOk && !allowMaliciousGovernor) _flag(V_LIVENESS, "honest proposal failed");
    }

    function govCancel(uint8 algSeed, uint256 rSeed) external {
        ++count["govCancel"];
        if (!created[0]) return;
        uint8 alg = uint8(1 + algSeed % 3);
        (address next,) = registry.pending(alg);
        if (next == address(0)) return;
        bool done =
            _exec(0, _one(address(registry), 0, abi.encodeCall(registry.cancel, (alg))), 0, rSeed, false, false, "govCancel");
        if (done) ghost_readyAt[alg] = 0;
    }

    function activate(uint8 algSeed, bool warpToReady) external {
        ++count["activate"];
        uint8 alg = uint8(1 + algSeed % 3);
        (address next, uint64 readyAt) = registry.pending(alg);
        if (warpToReady && next != address(0) && _now() < readyAt) vm.warp(readyAt);
        _begin(Kind.ACTIVATE, 0, "activate");
        actAlg = alg;
        bool ok;
        try registry.activate(alg) {
            ok = true;
        } catch {}
        _end(ok);
        if (ok && next == address(0)) _flag(V_REGISTRY, "activated nothing");
        if (ok) ghost_readyAt[alg] = 0;
    }

    // ================================================================ views for the invariants

    function pkOf(uint256 slot) external view returns (bytes memory) {
        return pk[slot];
    }

    function pendPkOf(uint256 slot) external view returns (bytes memory) {
        return pendPk[slot];
    }

    function okNameCount() external view returns (uint256) {
        return okNames.length;
    }

    function eoaCount() external view returns (uint256) {
        return eoas.length;
    }
}

abstract contract QBInvariantBase is Base {
    QBHandler internal h;

    function _deploy(bool approvals, bool counterfactual, bool malicious) internal {
        h = new QBHandler(
            QBHandler.Deps(boys, factory, registry, canary, renderer, falcon, slh), canaryKey, approvals, counterfactual, malicious
        );
        vm.warp(mintStart);
        h.bootstrap();
        registry.setGovernor(address(h.seals(0)));
        targetContract(address(h));
    }

    function _selectors(bool malicious) internal pure returns (bytes4[] memory s) {
        s = new bytes4[](malicious ? 10 : 40);
        if (malicious) {
            s[0] = QBHandler.govPropose.selector;
            s[1] = QBHandler.activate.selector;
            s[2] = QBHandler.attackForge.selector;
            s[3] = QBHandler.ownerNoop.selector;
            s[4] = QBHandler.mint.selector;
            s[5] = QBHandler.sealTransfer.selector;
            s[6] = QBHandler.govCancel.selector;
            s[7] = QBHandler.warp.selector;
            s[8] = QBHandler.rotateKey.selector;
            s[9] = QBHandler.startRecovery.selector;
            return s;
        }
        s[0] = QBHandler.mint.selector;
        s[1] = QBHandler.mintWrongPrice.selector;
        s[2] = QBHandler.eoaTransfer.selector;
        s[3] = QBHandler.sealTransfer.selector;
        s[4] = QBHandler.sealBatchAtomic.selector;
        s[5] = QBHandler.sealApprove.selector;
        s[6] = QBHandler.operatorMove.selector;
        s[7] = QBHandler.attackDirect.selector;
        s[8] = QBHandler.attackForge.selector;
        s[9] = QBHandler.rotateKey.selector;
        s[10] = QBHandler.setBackup.selector;
        s[11] = QBHandler.cancelRecovery.selector;
        s[12] = QBHandler.startRecovery.selector;
        s[13] = QBHandler.finishRecovery.selector;
        s[14] = QBHandler.createSeal.selector;
        s[15] = QBHandler.ownerNoop.selector;
        s[16] = QBHandler.erc1271.selector;
        s[17] = QBHandler.withdraw.selector;
        s[18] = QBHandler.fundCanary.selector;
        s[19] = QBHandler.breakRung.selector;
        s[20] = QBHandler.payoutRung.selector;
        s[21] = QBHandler.donateCanary.selector;
        s[22] = QBHandler.forceEth.selector;
        s[23] = QBHandler.warp.selector;
        s[24] = QBHandler.checkTokenURI.selector;
        s[25] = QBHandler.govPropose.selector;
        s[26] = QBHandler.govCancel.selector;
        s[27] = QBHandler.activate.selector;
        // weight the core actions
        s[28] = QBHandler.mint.selector;
        s[29] = QBHandler.sealTransfer.selector;
        s[30] = QBHandler.attackForge.selector;
        s[31] = QBHandler.withdraw.selector;
        s[32] = QBHandler.eoaTransfer.selector;
        s[33] = QBHandler.mintBulk.selector;
        s[34] = QBHandler.mintBulk.selector;
        s[35] = QBHandler.finishRecovery.selector;
        s[36] = QBHandler.finishRecovery.selector;
        s[37] = QBHandler.operatorMove.selector;
        s[38] = QBHandler.operatorMove.selector;
        s[39] = QBHandler.activate.selector;
    }

    /// Coverage: which steps succeeded in each run, appended to $QB_COVERAGE_FILE if set.
    function afterInvariant() public {
        string memory file = vm.envOr("QB_COVERAGE_FILE", string(""));
        if (bytes(file).length == 0) return;
        string memory line = "run:";
        for (uint256 i; i < h.okNameCount(); ++i) {
            string memory n = h.okNames(i);
            line = string.concat(line, " ", n, "=", vm.toString(h.okCount(n)));
        }
        line = string.concat(line, " minted=", vm.toString(boys.totalMinted()), " fallen=", vm.toString(canary.fallenMask()));
        line = string.concat(line, " closed=", vm.toString(h.ghost_canaryClosed()), " funded=", vm.toString(h.ghost_canaryFunded()));
        vm.writeLine(file, line);
    }

    function _no(bytes32 k) internal view {
        assertEq(h.violations(k), 0, h.firstViolation(k));
    }
}

/// Every promise that must hold.
contract QBInvariants is QBInvariantBase {
    function setUp() public override {
        super.setUp();
        _deploy(true, true, false);
        targetSelector(FuzzSelector(address(h), _selectors(false)));
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 120
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_money() public view {
        uint256 cut = boys.CANARY_CUT();
        uint256 minted = boys.totalMinted();
        assertEq(h.ghost_paid(), boys.PRICE() * minted, "paid != price * minted");
        assertEq(
            h.ghost_canaryFunded() + h.ghost_withdrawn() + address(boys).balance,
            h.ghost_paid() + h.ghost_forcedBoys(),
            "canary + treasury + held != paid + forced"
        );
        assertEq(treasury.balance, h.ghost_withdrawn(), "treasury got money outside withdraw");
        assertLe(h.ghost_canaryFunded(), 1 ether, "canary got more than 1 ETH from the sale");
        assertEq(
            h.ghost_canaryFunded() + h.ghost_canaryClosed() + boys.canaryOwed(), cut * minted, "canary share accounting"
        );
        assertGe(address(boys).balance, boys.canaryOwed(), "canary reserve not covered");
        assertEq(boys.canaryOwed() % cut, 0, "canaryOwed not a whole number of cuts");
        assertLe(
            h.ghost_withdrawn(),
            h.ghost_paid() - cut * minted + h.ghost_canaryClosed() + h.ghost_forcedBoys(),
            "treasury took the canary's share"
        );
        assertEq(
            address(canary).balance,
            h.ghost_canaryFunded() + h.ghost_canaryOtherIn() - h.ghost_canaryOut(),
            "canary balance does not match its inflows"
        );
        uint256 bounties;
        for (uint256 r = 1; r <= 4; ++r) {
            bounties += canary.rungInfo(r).bounty;
        }
        assertGe(address(canary).balance, bounties, "canary owes more than it holds");
        _no(h.V_MONEY());
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 120
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_supplyAndSealing() public view {
        uint256 m = boys.totalMinted();
        assertLe(m, 512, "totalMinted > 512");
        uint256 sum = boys.balanceOf(h.attacker());
        for (uint256 i; i < h.eoaCount(); ++i) {
            sum += boys.balanceOf(h.eoas(i));
        }
        for (uint256 i; i < 6; ++i) {
            sum += boys.balanceOf(address(h.seals(i)));
        }
        assertEq(sum, m, "a Boy is somewhere unexpected");
        assertEq(boys.balanceOf(h.attacker()), 0, "attacker holds a Boy");
        for (uint256 id = 1; id <= m; ++id) {
            address owner = boys.ownerOf(id);
            assertEq(boys.isSealed(id), factory.isSeal(owner), "isSealed != factory.isSeal(owner)");
        }
        _no(h.V_SUPPLY());
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 120
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_sealAuthorization() public view {
        _no(h.V_UNAUTH_EXIT());
        _no(h.V_FORGERY());
        _no(h.V_NONCE());
        _no(h.V_KEY());
        _no(h.V_BACKUP());
        _no(h.V_1271());
        _no(h.V_HANDLER());
        for (uint256 i; i < 6; ++i) {
            if (!h.created(i)) continue;
            assertEq(h.seals(i).keyHash(), keccak256(h.pkOf(i)), "model and chain disagree on a Seal key");
        }
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 120
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_recoveryAndRegistry() public view {
        uint256 nowTs = vm.getBlockTimestamp();
        for (uint256 i; i < 6; ++i) {
            if (!h.created(i)) continue;
            Seal s = h.seals(i);
            bytes32 pend = s.pendingKeyHash();
            uint64 readyAt = s.recoveryReadyAt();
            assertEq(pend == 0, readyAt == 0, "pending key and ready time disagree");
            assertLe(readyAt, nowTs + 7 days, "recovery ready later than 7 days");
            bytes memory p = h.pendPkOf(i);
            if (p.length != 0) assertEq(pend, keccak256(p), "model and chain disagree on pending recovery");
            else assertEq(pend, bytes32(0), "unexpected pending recovery");
        }
        for (uint8 a = 1; a <= 3; ++a) {
            address v = registry.verifierOf(a);
            if (v == address(0)) continue;
            VerifierRegistry.KnownAnswer memory k = registry.knownAnswer(a);
            assertTrue(IPQVerifier(v).verify(k.publicKey, k.message, k.signature), "active verifier fails its KAT");
        }
        _no(h.V_RECOVERY());
        _no(h.V_REGISTRY());
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 120
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_liveness() public view {
        _no(h.V_LIVENESS());
    }
}

/// Stricter readings of the promises. These fail with the current design.
contract QBDesignInvariants is QBInvariantBase {
    function setUp() public override {
        super.setUp();
        _deploy(true, true, false);
        targetSelector(FuzzSelector(address(h), _selectors(false)));
    }

    /// "A sealed Boy can only move with a post-quantum signature", read literally: every Boy that
    /// leaves a Seal leaves inside a Falcon-signed execute of that Seal.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 60
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_DESIGN_sealedBoysLeaveOnlyViaExecute() public view {
        _no(h.V_NON_EXEC_EXIT());
    }

    /// Indexers and marketplaces follow Sealed/Unsealed/MetadataUpdate. The state they rebuild
    /// from those events should match isSealed.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 60
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_DESIGN_sealedEventsMatchState() public view {
        uint256 m = boys.totalMinted();
        for (uint256 id = 1; id <= m; ++id) {
            assertEq(h.sealedByEvents(id), boys.isSealed(id), string.concat("events disagree for Boy #", vm.toString(id)));
        }
    }
}

/// A captured (or careless) governor. Seal 0 is the governor; it proposes verifiers that pass the
/// known-answer test but are not honest.
contract QBGovernorInvariants is QBInvariantBase {
    function setUp() public override {
        super.setUp();
        _deploy(false, false, true);
        targetSelector(FuzzSelector(address(h), _selectors(true)));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_GOV_noBoyLeavesWithoutOwnerSignature() public view {
        _no(h.V_UNAUTH_EXIT());
        _no(h.V_FORGERY());
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_GOV_ownersCanAlwaysUseTheirSeal() public view {
        _no(h.V_LIVENESS());
    }
}

/// Deterministic proofs for each invariant break above.
contract QBInvariantFindingsPoC is Base {
    bytes32 internal constant T_SEALED = keccak256("Sealed(uint256,address)");
    bytes32 internal constant T_METADATA = keccak256("MetadataUpdate(uint256)");

    function _thief() internal returns (address) {
        return makeAddr("quantum thief");
    }

    /// Finding: an approval granted by a Seal moves its Boys with only an ECDSA signature, the Boy
    /// still reads "Sealed", and neither key rotation nor backup recovery revokes it.
    function test_poc_approvedOperatorMovesSealedBoyWithoutFalcon() public {
        Seal seal = _aliceSeal();
        _mint(address(seal), 2); // Boys #1 and #2, sealed
        address hot = makeAddr("hot wallet or marketplace conduit (ECDSA admin)");
        _exec(seal, alicePk, _call(address(boys), 0, abi.encodeCall(boys.setApprovalForAll, (hot, true))), 0);

        // The owner rotates the Falcon key (or a recovery replaces it): the approval survives.
        bytes memory newPk = bytes("alice new falcon key");
        _exec(seal, alicePk, _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, _possession(seal, newPk)))), 0);
        bytes memory recPk = bytes("alice recovered falcon key");
        bytes memory bsig = slh.sign(aliceBackupPk, abi.encodePacked(seal.recoveryDigest(keccak256(recPk), 0)));
        seal.startRecovery(keccak256(recPk), aliceBackupPk, bsig);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        seal.finishRecovery(recPk, _possession(seal, recPk));

        assertTrue(boys.isSealed(1), "art and isSealed still say Sealed");
        assertTrue(boys.isApprovedForAll(address(seal), hot), "approval survived rotation and recovery");
        // Whoever holds (or quantum-recovers) the operator's ECDSA key moves the Boy. No Falcon signature.
        vm.prank(hot);
        boys.transferFrom(address(seal), _thief(), 1);
        assertEq(boys.ownerOf(1), _thief());
    }

    /// Finding: Boys sent to a Seal's predicted address become sealed when the Seal is created,
    /// with no Sealed or MetadataUpdate event at any point.
    function test_poc_counterfactualSealingEmitsNoEvents() public {
        address predicted = factory.sealAddress(keccak256(alicePk), SLH, keccak256(aliceBackupPk));
        vm.recordLogs();
        _mint(predicted, 1);
        assertFalse(boys.isSealed(1), "dormant before the Seal exists");
        _aliceSeal();
        assertTrue(boys.isSealed(1), "sealed once it exists");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(boys)) continue;
            assertTrue(logs[i].topics[0] != T_SEALED, "no Sealed event");
            assertTrue(logs[i].topics[0] != T_METADATA, "no MetadataUpdate event");
        }
    }

    /// Related: sealAddress() answers for parameters createSeal will never accept, so Boys sent
    /// there are stuck forever (backup alg = Falcon, zero backup hash) or until the governor adds
    /// the algorithm (ML-DSA-87, which Seal.sol lists as a backup choice).
    function test_poc_boysAtAnUncreatableSealAddressAreStuck() public {
        address deadForever = factory.sealAddress(keccak256(alicePk), FALCON, keccak256(aliceBackupPk));
        address deadUntilGov = factory.sealAddress(keccak256(alicePk), MLDSA, keccak256(aliceBackupPk));
        _mint(deadForever, 1);
        _mint(deadUntilGov, 1);
        bytes memory s1 = falcon.sign(alicePk, abi.encodePacked(factory.createDigest(keccak256(alicePk), FALCON, keccak256(aliceBackupPk))));
        bytes memory s2 = falcon.sign(alicePk, abi.encodePacked(factory.createDigest(keccak256(alicePk), MLDSA, keccak256(aliceBackupPk))));
        vm.expectRevert(SealFactory.BadBackup.selector);
        factory.createSeal(alicePk, FALCON, keccak256(aliceBackupPk), s1);
        vm.expectRevert(SealFactory.BadBackup.selector);
        factory.createSeal(alicePk, MLDSA, keccak256(aliceBackupPk), s2);
        assertEq(boys.ownerOf(1), deadForever);
        assertEq(boys.ownerOf(2), deadUntilGov);
    }

    function _govSetup() internal returns (Seal gov, bytes memory govPk) {
        govPk = bytes("governor falcon key");
        gov = _sealFor(govPk, bytes("governor backup key"));
        registry.setGovernor(address(gov));
    }

    /// Finding: the known-answer test does not constrain a malicious verifier. After 30 days,
    /// anyone can move any sealed Boy with a magic signature.
    function test_poc_capturedGovernorStealsEverySealedBoy() public {
        (Seal gov, bytes memory govPk) = _govSetup();
        Seal victim = _aliceSeal();
        _mint(address(victim), 1);
        KatGamingVerifier evil = new KatGamingVerifier(IPQVerifier(address(falcon)));
        VerifierRegistry.KnownAnswer memory none;
        _exec(gov, govPk, _call(address(registry), 0, abi.encodeCall(registry.propose, (FALCON, address(evil), none))), 0);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON); // anyone

        Seal.Call[] memory theft = _call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(victim), _thief(), 1)));
        vm.prank(_thief());
        victim.execute(theft, vm.getBlockTimestamp() + 1, 0, alicePk, abi.encodePacked(evil.MAGIC()));
        assertEq(boys.ownerOf(1), _thief());
    }

    /// Finding: a verifier that passes the known answer but nothing else freezes every Seal,
    /// including the governor, so it can never be undone. Backup recovery cannot help either,
    /// because finishRecovery needs a Falcon proof of possession.
    function test_poc_katOnlyVerifierFreezesEverySealAndTheGovernorForever() public {
        (Seal gov, bytes memory govPk) = _govSetup();
        Seal victim = _aliceSeal();
        _mint(address(victim), 1);
        VerifierRegistry.KnownAnswer memory k = registry.knownAnswer(FALCON);
        KatOnlyVerifier brick = new KatOnlyVerifier(k.publicKey, k.message, k.signature);
        VerifierRegistry.KnownAnswer memory none;
        _exec(gov, govPk, _call(address(registry), 0, abi.encodeCall(registry.propose, (FALCON, address(brick), none))), 0);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON);

        // the owner cannot move the Boy
        Seal.Call[] memory out = _call(address(boys), 0, abi.encodeCall(boys.transferFrom, (address(victim), alice, 1)));
        uint256 dl = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(victim, alicePk, out, dl, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        victim.execute(out, dl, 0, alicePk, sig);

        // the governor cannot propose a fix
        MockPQVerifier fixed_ = new MockPQVerifier("falcon");
        Seal.Call[] memory fix = _call(address(registry), 0, abi.encodeCall(registry.propose, (FALCON, address(fixed_), none)));
        bytes memory gsig = _signExec(gov, govPk, fix, dl, 0);
        vm.expectRevert(Seal.BadSignature.selector);
        gov.execute(fix, dl, 0, govPk, gsig);

        // the backup key can start a recovery but it can never finish
        bytes memory recPk = bytes("alice recovered falcon key");
        bytes memory bsig = slh.sign(aliceBackupPk, abi.encodePacked(victim.recoveryDigest(keccak256(recPk), 0)));
        victim.startRecovery(keccak256(recPk), aliceBackupPk, bsig);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        bytes memory poss = _possession(victim, recPk);
        vm.expectRevert(Seal.BadSignature.selector);
        victim.finishRecovery(recPk, poss);
        assertEq(boys.ownerOf(1), address(victim));
    }
    /// Finding (low): execute signs no gas amount, so a relayer can pick a gas limit at which a
    /// heavy inner call behind a failure-swallowing target runs out of gas while execute itself
    /// succeeds: the nonce is used and the fee is paid, but the owner's action never happened.
    function test_poc_relayerStarvesHeavyInnerCall() public {
        Seal seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
        BestEffortTarget be = new BestEffortTarget();
        GasBurner burner = new GasBurner();
        Seal.Call[] memory c = _call(
            address(be), 0, abi.encodeCall(BestEffortTarget.run, (address(burner), abi.encodeCall(GasBurner.burn, (20_000))))
        );
        uint256 dl = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, c, dl, 0.01 ether);
        bytes memory cd = abi.encodeCall(Seal.execute, (c, dl, 0.01 ether, alicePk, sig));
        uint256 snap = vm.snapshotState();

        // honest relayer, enough gas: the work runs
        vm.prank(relayer);
        (bool ok,) = address(seal).call{gas: 10_000_000}(cd);
        assertTrue(ok);
        assertEq(be.done(), 1);

        // griefing relayer: lowest gas limit at which execute still succeeds
        vm.revertToState(snap);
        uint256 g = 60_000;
        for (; g < 3_000_000; g += 2_000) {
            vm.revertToState(snap);
            vm.prank(relayer);
            (ok,) = address(seal).call{gas: g}(cd);
            if (ok) break;
        }
        assertTrue(ok, "execute succeeded");
        assertEq(seal.nonce(), 1, "nonce used");
        assertEq(relayer.balance, 0.01 ether, "fee paid");
        assertEq(be.done(), 0, "but the signed action did not happen");
    }
}
