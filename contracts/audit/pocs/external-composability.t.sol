// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC1363} from "@openzeppelin/contracts/token/ERC20/extensions/ERC1363.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {SealFactory} from "../src/seal/SealFactory.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {QuantumBoys} from "../src/QuantumBoys.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {MockPQVerifier} from "./mocks/MockPQVerifier.sol";

// ---------------------------------------------------------------- vendored minimal integrations

/// USDC v2.2-style permit: `bytes signature`, checked with SignatureChecker (ERC-1271 for contracts).
contract MiniUSDC is ERC20 {
    bytes32 public constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    constructor() ERC20("USD Coin", "USDC") {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("USD Coin"),
                keccak256("2"),
                block.chainid,
                address(this)
            )
        );
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }

    function permitDigest(address owner, address spender, uint256 value, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return MessageHashUtils.toTypedDataHash(
            DOMAIN_SEPARATOR, keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonces[owner], deadline))
        );
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, bytes memory signature)
        external
    {
        require(deadline >= block.timestamp, "expired");
        bytes32 d = permitDigest(owner, spender, value, deadline);
        nonces[owner]++;
        require(SignatureChecker.isValidSignatureNow(owner, d, signature), "invalid signature");
        _approve(owner, spender, value);
    }
}

/// Seaport-style "validate": once any caller validates a signed order, the signature is never checked again.
contract MiniSeaport {
    struct Order {
        address offerer;
        IERC20 offerToken;
        uint256 offerAmount;
        uint256 endTime;
        uint256 salt;
    }

    mapping(bytes32 => bool) public validated;
    mapping(bytes32 => bool) public filled;

    function orderHash(Order calldata o) public pure returns (bytes32) {
        return keccak256(abi.encode(o));
    }

    function validate(Order calldata o, bytes calldata sig) external {
        bytes32 h = orderHash(o);
        require(SignatureChecker.isValidSignatureNow(o.offerer, h, sig), "bad sig");
        validated[h] = true;
    }

    function fulfill(Order calldata o, bytes calldata sig) external {
        bytes32 h = orderHash(o);
        require(block.timestamp <= o.endTime && !filled[h], "dead");
        if (!validated[h]) require(SignatureChecker.isValidSignatureNow(o.offerer, h, sig), "bad sig");
        filled[h] = true;
        o.offerToken.transferFrom(o.offerer, msg.sender, o.offerAmount);
    }
}

/// An integrator that (wrongly, but commonly) uses the signature bytes as its replay key. Safe for
/// EOAs under OpenZeppelin ECDSA (non-malleable), not for Seals.
contract ChequeBook {
    IERC20 public immutable token;
    mapping(bytes32 => bool) public used;

    constructor(IERC20 t) {
        token = t;
    }

    function chequeHash(address payer, address to, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode(address(this), payer, to, amount));
    }

    function cash(address payer, address to, uint256 amount, bytes calldata sig) external {
        bytes32 k = keccak256(sig);
        require(!used[k], "used");
        used[k] = true;
        require(SignatureChecker.isValidSignatureNow(payer, chequeHash(payer, to, amount), sig), "bad sig");
        token.transferFrom(payer, to, amount);
    }
}

/// Safe <= 1.4.1 contract-signature path (legacy ERC-1271) and approveHash path.
interface ILegacy1271 {
    function isValidSignature(bytes calldata data, bytes calldata sig) external view returns (bytes4);
}

contract MiniSafe141 {
    mapping(address => mapping(bytes32 => uint256)) public approvedHashes;

    function approveHash(bytes32 h) external {
        approvedHashes[msg.sender][h] = 1;
    }

    function checkContractSignature(address owner, bytes calldata data, bytes calldata sig) external view {
        require(ILegacy1271(owner).isValidSignature(data, sig) == 0x20c13b0b, "GS024");
    }

    function checkApprovedHash(address owner, bytes32 h) external view {
        require(approvedHashes[owner][h] != 0, "GS025");
    }
}

/// An integrator that gives sealed holders a perk, reading isSealed() at call time.
contract SealedPerk {
    QuantumBoys public immutable boys;
    mapping(uint256 => address) public badge;

    constructor(QuantumBoys b) {
        boys = b;
    }

    function claim(uint256 id) external {
        require(boys.isSealed(id), "not sealed");
        require(boys.ownerOf(id) == msg.sender, "not owner");
        badge[id] = msg.sender;
    }
}

contract FlashSealer {
    function run(
        QuantumBoys boys,
        Seal seal,
        uint256 id,
        Seal.Call[] calldata calls,
        uint256 deadline,
        bytes calldata pk,
        bytes calldata sig
    ) external {
        boys.transferFrom(msg.sender, address(seal), id); // sealing needs no signature
        seal.execute(calls, deadline, 0, pk, sig); // claim perk + move straight back out
    }
}

contract LegacyPayer {
    function pay(address payable to) external payable {
        to.transfer(msg.value); // 2300 gas stipend (WETH9, old auctions/refunds/airdrops)
    }
}

contract MiniWETH9 {
    mapping(address => uint256) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw(uint256 wad) external {
        balanceOf[msg.sender] -= wad;
        payable(msg.sender).transfer(wad); // as in WETH9
    }
}

contract Mini1363 is ERC1363 {
    constructor() ERC20("T", "T") {}

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }
}

/// What a holder of the deployer's ECDSA key deploys at the factory's address on another chain.
contract SquatImpl {
    address public immutable thief;

    constructor(address t) {
        thief = t;
    }

    function sweep() external {
        payable(thief).transfer(address(this).balance);
    }
}

contract SquatFactory {
    address public immutable implementation;

    constructor() {
        implementation = address(new SquatImpl(tx.origin)); // first CREATE: same address as the real Seal impl
    }

    function squat(bytes32 salt) external returns (address) {
        return Clones.cloneDeterministic(implementation, salt);
    }
}

contract Noop {
    fallback() external payable {}
}

/// Passes the registry's known-answer test, accepts everything else.
contract KatPassingBackdoor is IPQVerifier {
    MockPQVerifier public immutable honest;
    bytes32 public immutable katKey;

    constructor(MockPQVerifier h, bytes memory katPk) {
        honest = h;
        katKey = keccak256(katPk);
    }

    function verify(bytes calldata pk, bytes calldata m, bytes calldata s) external view returns (bool) {
        if (keccak256(pk) == katKey) return honest.verify(pk, m, s);
        return true;
    }
}

// ---------------------------------------------------------------- tests

contract ComposabilityTest is Base {
    Seal seal;

    function setUp() public override {
        super.setUp();
        seal = _aliceSeal();
        vm.deal(address(seal), 1 ether);
    }

    function _sig1271(Seal s, bytes memory pk, bytes32 h) internal view returns (bytes memory) {
        return abi.encode(pk, falcon.sign(pk, abi.encodePacked(s.erc1271Digest(h))));
    }

    function _rotate(bytes memory oldPk, bytes memory newPk) internal {
        _exec(seal, oldPk, _call(address(seal), 0, abi.encodeCall(Seal.rotateKey, (newPk, _possession(seal, newPk)))), 0);
    }

    // (c) one gasless Falcon signature -> standing allowance to an ECDSA spender, survives rotateKey
    function test_1271Permit_allowanceOutlivesRotation() public {
        MiniUSDC usdc = new MiniUSDC();
        usdc.mint(address(seal), 1_000_000e6);
        address hotSpender = makeAddr("ecdsa spender (dapp / session key / phisher)");

        uint256 deadline = vm.getBlockTimestamp() + 1 days;
        bytes32 d = usdc.permitDigest(address(seal), hotSpender, type(uint256).max, deadline);
        bytes memory sig = _sig1271(seal, alicePk, d);
        usdc.permit(address(seal), hotSpender, type(uint256).max, deadline, sig); // anyone submits; no execute
        assertEq(usdc.allowance(address(seal), hotSpender), type(uint256).max);

        // Holder rotates (or recovers) the Falcon key. The allowance doesn't care.
        _rotate(alicePk, bytes("alice new falcon"));
        assertEq(seal.isValidSignature(d, sig), bytes4(0xffffffff), "old 1271 sig is dead...");

        // ...but the ECDSA spender (key recoverable by a quantum attacker) drains with no PQ signature.
        vm.prank(hotSpender);
        usdc.transferFrom(address(seal), hotSpender, 1_000_000e6);
        assertEq(usdc.balanceOf(address(seal)), 0);
    }

    // (c) Seaport-style validate(): a signed order outlives rotateKey once anyone validates it.
    function test_validatedOrder_outlivesRotation() public {
        MiniUSDC weth = new MiniUSDC();
        weth.mint(address(seal), 10 ether);
        MiniSeaport sp = new MiniSeaport();
        _exec(seal, alicePk, _call(address(weth), 0, abi.encodeCall(IERC20.approve, (address(sp), type(uint256).max))), 0);

        MiniSeaport.Order memory o =
            MiniSeaport.Order(address(seal), IERC20(address(weth)), 5 ether, vm.getBlockTimestamp() + 180 days, 1);
        bytes memory sig = _sig1271(seal, alicePk, sp.orderHash(o));
        vm.prank(bob);
        sp.validate(o, sig); // anyone holding the public order can do this

        _rotate(alicePk, bytes("alice new falcon")); // holder believes old signatures are now void
        vm.prank(bob);
        sp.fulfill(o, ""); // no signature at all needed any more
        assertEq(weth.balanceOf(bob), 5 ether);
    }

    // Malleable 1271 encoding -> replay against integrators keyed on signature bytes
    function test_1271Signature_isMalleable_chequeReplayed() public {
        MiniUSDC usdc = new MiniUSDC();
        usdc.mint(address(seal), 300e6);
        ChequeBook cb = new ChequeBook(IERC20(address(usdc)));
        _exec(seal, alicePk, _call(address(usdc), 0, abi.encodeCall(IERC20.approve, (address(cb), type(uint256).max))), 0);

        bytes memory sig = _sig1271(seal, alicePk, cb.chequeHash(address(seal), bob, 100e6));
        vm.prank(bob);
        cb.cash(address(seal), bob, 100e6, sig);

        bytes memory sig2 = bytes.concat(sig, bytes32(uint256(1))); // trailing junk: abi.decode ignores it
        bytes memory sig3 = bytes.concat(sig, bytes32(uint256(2)));
        vm.startPrank(bob);
        cb.cash(address(seal), bob, 100e6, sig2);
        cb.cash(address(seal), bob, 100e6, sig3);
        vm.stopPrank();
        assertEq(usdc.balanceOf(bob), 300e6, "one cheque cashed three times");
    }

    // (a) Safe <= 1.4.1 legacy contract signatures: Seal can't produce one; only approveHash works.
    function test_safe141_legacy1271_notSupported_approveHashWorks() public {
        MiniSafe141 safe = new MiniSafe141();
        bytes memory txData = abi.encodePacked(bytes2(0x1901), keccak256("domain"), keccak256("safeTx"));
        bytes32 h = keccak256(txData);
        bytes memory sig = _sig1271(seal, alicePk, h);
        assertEq(seal.isValidSignature(h, sig), IERC1271.isValidSignature.selector); // modern 1271 fine
        vm.expectRevert(); // no isValidSignature(bytes,bytes), no fallback
        safe.checkContractSignature(address(seal), txData, sig);

        _exec(seal, alicePk, _call(address(safe), 0, abi.encodeCall(MiniSafe141.approveHash, (h))), 0);
        safe.checkApprovedHash(address(seal), h);
    }

    // (a)/(b) EIP-7702: an ECDSA EOA with a delegation has code, so setGovernor accepts it.
    function test_setGovernor_accepts7702DelegatedEOA_thenBackdoor() public {
        (address eoa, uint256 eoaKey) = makeAddrAndKey("deployer's 7702 smart EOA");
        Noop impl = new Noop();
        vm.signAndAttachDelegation(address(impl), eoaKey);
        (bool ok,) = eoa.call(""); // the 7702 tx
        assertTrue(ok);
        assertEq(eoa.code.length, 23);

        registry.setGovernor(eoa); // "must be a contract controlled by post-quantum keys"
        assertEq(registry.governor(), eoa);

        // The secp256k1 key alone now governs. A KAT-passing backdoor goes in after 30 days.
        KatPassingBackdoor bd = new KatPassingBackdoor(falcon, registry.knownAnswer(FALCON).publicKey);
        VerifierRegistry.KnownAnswer memory none;
        vm.prank(eoa);
        registry.propose(FALCON, address(bd), none);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(FALCON);

        _mint(address(seal), 1);
        assertTrue(boys.isSealed(1));
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), bob, 1)));
        seal.execute(calls, vm.getBlockTimestamp() + 1, 0, alicePk, hex"00"); // garbage signature
        assertEq(boys.ownerOf(1), bob);
    }

    // (d) flash-sealing: isSealed() is true for one call inside one tx.
    function test_flashSeal_foolsPerkIntegrator() public {
        SealedPerk perk = new SealedPerk(boys);
        FlashSealer fs = new FlashSealer();
        _mint(alice, 1);
        vm.prank(alice);
        boys.setApprovalForAll(address(fs), true);

        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(perk), 0, abi.encodeCall(SealedPerk.claim, (1)));
        calls[1] = Seal.Call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);

        vm.prank(alice);
        fs.run(boys, seal, 1, calls, deadline, alicePk, sig);
        assertEq(perk.badge(1), address(seal), "perk granted as 'sealed'");
        assertEq(boys.ownerOf(1), alice, "Boy back in the ECDSA wallet, same tx");
        assertFalse(boys.isSealed(1));
    }

    // (e) 2300-gas ETH pushes fail when the clone's implementation is cold (any third-party tx).
    function test_sealCannotReceive2300GasEth_whenCold() public {
        LegacyPayer p = new LegacyPayer();
        vm.deal(address(this), 2 ether);
        vm.cool(factory.implementation());
        vm.expectRevert(); // EIP-1167 DELEGATECALL to a cold implementation costs 2600 > 2300 stipend
        p.pay{value: 1 ether}(payable(address(seal)));

        // Pull pattern inside the Seal's own execute (implementation already warm): works.
        MiniWETH9 weth = new MiniWETH9();
        Seal.Call[] memory calls = new Seal.Call[](2);
        calls[0] = Seal.Call(address(weth), 0.5 ether, abi.encodeCall(MiniWETH9.deposit, ()));
        calls[1] = Seal.Call(address(weth), 0, abi.encodeCall(MiniWETH9.withdraw, (0.5 ether)));
        _exec(seal, alicePk, calls, 0);
        assertEq(address(seal).balance, 1 ether);
    }

    // (e) ERC-1363 transferAndCall to a Seal reverts; plain transfer works.
    function test_erc1363_transferAndCall_toSeal_reverts() public {
        Mini1363 t = new Mini1363();
        t.mint(address(this), 10);
        vm.expectRevert();
        t.transferAndCall(address(seal), 1);
        t.transfer(address(seal), 1);
        assertEq(t.balanceOf(address(seal)), 1);
    }

    // (e) Seal addresses on other chains belong to whoever controls the factory deployer's ECDSA key.
    function test_sealAddressSquattableOnOtherChains() public {
        address deployer = makeAddr("deployer EOA");
        bytes32 kh = keccak256(alicePk);
        bytes32 bh = keccak256(aliceBackupPk);
        uint256 snap = vm.snapshotState();

        // "Mainnet": the real factory, deployer nonce 7.
        vm.setNonce(deployer, 7);
        vm.prank(deployer, deployer);
        SealFactory real = new SealFactory(registry);
        address mainnetSeal = real.sealAddress(kh, SLH, bh);

        // "Another chain": same deployer key, same nonce, different code.
        vm.revertToState(snap);
        vm.setNonce(deployer, 7);
        vm.prank(deployer, deployer);
        SquatFactory fake = new SquatFactory();
        assertEq(address(fake), address(real));
        address squatted = fake.squat(keccak256(abi.encode(kh, SLH, bh))); // salt is public (SealCreated)
        assertEq(squatted, mainnetSeal, "holder's Seal address now runs the deployer's code");

        vm.deal(squatted, 3 ether); // L2 airdrop / mistaken withdrawal to "my Seal address"
        SquatImpl(squatted).sweep();
        assertEq(deployer.balance, 3 ether);
    }

    // (c) 65-byte (v,r,s) 1271 integrations (Uniswap v3 NPM permit, USDC v,r,s overload) can't carry a Falcon sig.
    function test_fixedLength1271_impossible() public view {
        bytes32 h = keccak256("x");
        bytes memory rsv = abi.encodePacked(keccak256("r"), keccak256("s"), uint8(27));
        try seal.isValidSignature(h, rsv) returns (bytes4 r) {
            assertEq(r, bytes4(0xffffffff));
        } catch {} // abi.decode of 65 bytes reverts: no Falcon key + signature fits in (v,r,s)
    }
}
