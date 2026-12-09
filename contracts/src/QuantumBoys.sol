// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {IERC4906} from "@openzeppelin/contracts/interfaces/IERC4906.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {ERC721Utils} from "@openzeppelin/contracts/token/ERC721/utils/ERC721Utils.sol";
import {IERC2981} from "@openzeppelin/contracts/interfaces/IERC2981.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {SealFactory} from "./seal/SealFactory.sol";
import {Seal} from "./seal/Seal.sol";
import {IQuantumBoysRenderer} from "./interfaces/IQuantumBoysRenderer.sol";
import {RoyaltySplitter} from "./RoyaltySplitter.sol";

/// @title  Quantum Boys
/// @notice 512 Boys, free to mint (gas only). A Boy is sealed while it sits in a Seal (a wallet that only acts
///         on a post-quantum signature) whose main verifier is trusted. Sealed Boys show their
///         colours; unsealed Boys stay grey and dormant.
///
///         A Boy in a Seal moves only by that Seal's own signed action:
///           - the Seal moves it itself, or
///           - the Seal approves someone *during* one signed action (for example to accept an
///             offer on a marketplace). Approvals a Seal gives are kept in transient storage and
///             honoured only while that Seal is executing, so they die with the action.
///           - the Seal lists it here at a fixed price (a signed action), and a buyer pays that
///             price. The Boy goes straight from the Seal to the buyer.
///
///         Sale: the art's 512 combinations are fixed and public before the sale; which Boy gets
///         which stays hidden until the sale is over, then comes from a block hash nobody knows at
///         mint time.
///
///         Phases, from mintStart: the first hour only wallets on the allowlist mint, 1 each; the
///         second hour (the allowlist overflow) up to 2 each in all, so a wallet that missed the
///         first hour can mint its 2 then; then the public sale, open to
///         everyone, until MAX_PER_WALLET (6) per wallet over the whole sale. A wallet is the
///         account that sends the transaction (or a Seal minting as its own signed action). The
///         allowlist is a Merkle root fixed at deploy; zero means nobody is on it.
///
///         Money: minting is free. ETH that reaches this contract other than as a seller's
///         proceeds goes to the treasury, which must be a Seal. Anyone can send it there
///         (withdraw); it can go nowhere else. A listed Boy's price goes to its
///         seller, less the collection's fee (FEE_PERCENT, 10%), which goes to the fee splitter:
///         half to the treasury, half to the artist. The seller is paid (or their part set aside
///         for them) before any code of the buyer's runs, and the four functions that move money
///         can't be entered again while one of them is running. Other marketplaces are asked for
///         the same 10% through EIP-2981 (royaltyInfo); paying it is up to them.
///
///         There is no owner. The sale settings, renderer, treasury and artist are fixed at deploy.
contract QuantumBoys is ERC721, IERC4906, IERC2981 {
    uint256 public constant MAX_SUPPLY = 512;
    /// Free: kept (as 0) so the price can still be read as before.
    uint256 public constant PRICE = 0;
    /// Per wallet over the whole sale.
    uint256 public constant MAX_PER_WALLET = 6;
    /// The allowlist hour, then the overflow hour, then the public sale.
    uint256 public constant ALLOWLIST_TIME = 1 hours;
    uint256 public constant OVERFLOW_TIME = 1 hours;
    /// Per allowlisted wallet: in the first hour, and in all by the end of the overflow hour.
    uint256 public constant FIRST_HOUR_CAP = 1;
    uint256 public constant ALLOWLIST_CAP = 2;
    /// Blocks between scheduling and the reveal block, about 14 minutes. Ethereum names the
    /// proposers of the next 64 slots in advance; 70 is past that, so whoever schedules the reveal
    /// can't pick who makes the reveal block. Whoever builds that block can still steer the result
    /// (audit run 2, QB-16: the owner's choice, documented in the README).
    uint256 public constant REVEAL_DELAY = 70;
    uint256 internal constant SELLER_GAS = 50_000;
    /// The collection's fee on a sale in the built-in market, and the royalty other marketplaces
    /// are asked for: half to the treasury, half to the artist (see RoyaltySplitter).
    uint256 public constant FEE_PERCENT = 10;

    bytes32 internal constant TOKEN_APPROVAL_TAG = keccak256("QuantumBoys/v2:seal-token-approval");
    bytes32 internal constant OPERATOR_TAG = keccak256("QuantumBoys/v2:seal-operator");
    bytes32 internal constant MONEY_LOCK = keccak256("QuantumBoys/v2:money-lock"); // transient

    struct Listing {
        address seller;
        uint96 price;
        uint64 expiry;
        uint64 sealEpoch; // for a Seal seller: its key epoch when it listed
        bool blind; // listed before the reveal: can't be bought once the reveal is scheduled
    }

    SealFactory public immutable sealFactory;
    IQuantumBoysRenderer public immutable renderer;
    address payable public immutable treasury;
    /// Takes the fee and pays it out, half to the treasury and half to the artist. Made here, so
    /// both are fixed for good.
    RoyaltySplitter public immutable royaltySplitter;
    uint256 public immutable mintStart;
    uint256 public immutable mintEnd;
    /// Root of the allowlist: a Merkle tree of keccak256(bytes.concat(keccak256(abi.encode(wallet)))),
    /// the OpenZeppelin standard leaf. Zero: nobody is on the allowlist.
    bytes32 public immutable allowlistRoot;

    uint256 public totalMinted;
    uint256 public proceedsOwed; // sum of proceedsOf
    uint256 public revealBlock;
    bytes32 public revealSeed;

    mapping(address wallet => uint256) public mintedBy;
    mapping(address seller => uint256) public proceedsOf;
    mapping(uint256 id => Listing) public listings;

    event Sealed(uint256 indexed id, address indexed seal);
    event Unsealed(uint256 indexed id, address indexed seal);
    event Withdrawn(uint256 amount);
    event RevealScheduled(uint256 blockNumber);
    event Revealed(bytes32 seed);
    event Listed(uint256 indexed id, address indexed seller, uint256 price, uint256 expiry);
    event ListingCancelled(uint256 indexed id);
    event Sold(uint256 indexed id, address indexed seller, address indexed buyer, uint256 price);

    error BadSetup();
    error TreasuryNotASeal();
    error ArtistNotASeal();
    error NotStarted();
    error SaleOver();
    error BadQuantity();
    error WalletLimit();
    error AllowlistOnly();
    error NotOnAllowlist();
    error SoldOut();
    error WrongPayment();
    error BadRecipient();
    error NothingToWithdraw();
    error PayFailed();
    error SaleNotOver();
    error RevealPending();
    error RevealChanged();
    error AlreadyRevealed();
    error TooEarly();
    error RevealMissed();
    error NotOwner();
    error NotListed();
    error BadPrice();
    error BadExpiry();
    error ListingExpired();
    error ListingPaused();
    error Reentrant();

    /// mint, withdraw, buy and claimProceeds can't run inside one another (see buy).
    modifier moneyLock() {
        if (_tload(MONEY_LOCK) != 0) revert Reentrant();
        _tstore(MONEY_LOCK, 1);
        _;
        _tstore(MONEY_LOCK, 0);
    }

    /// `artist_`: the artist's Seal. It may not exist yet: a Seal's address follows from its two
    /// keys, so the artist can make it later with the keys behind this address, and whatever
    /// arrives before then waits there. An address that already holds code must be a factory Seal.
    constructor(
        SealFactory sealFactory_,
        IQuantumBoysRenderer renderer_,
        address payable treasury_,
        address payable artist_,
        uint256 mintStart_,
        uint256 mintEnd_,
        bytes32 allowlistRoot_
    ) ERC721("Quantum Boys", "QBOY") {
        if (address(sealFactory_).code.length == 0 || address(renderer_).code.length == 0) revert BadSetup();
        // The public sale must have some time of its own after the two allowlist hours.
        if (mintEnd_ <= mintStart_ + ALLOWLIST_TIME + OVERFLOW_TIME) revert BadSetup();
        if (!sealFactory_.isSeal(treasury_)) revert TreasuryNotASeal();
        if (artist_ == address(0)) revert BadSetup();
        if (artist_.code.length != 0 && !sealFactory_.isSeal(artist_)) revert ArtistNotASeal();
        sealFactory = sealFactory_;
        renderer = renderer_;
        treasury = treasury_;
        royaltySplitter = new RoyaltySplitter(treasury_, artist_);
        mintStart = mintStart_;
        mintEnd = mintEnd_;
        allowlistRoot = allowlistRoot_;
    }

    // ------------------------------------------------------------------ sale

    /// @notice The public sale: mint `quantity` Boys to `to`, from the end of the two allowlist
    ///         hours. Minting straight into a Seal mints them sealed. At most MAX_PER_WALLET per
    ///         wallet, over the whole sale.
    function mint(address to, uint256 quantity) external payable moneyLock {
        if (block.timestamp < mintStart) revert NotStarted();
        if (block.timestamp < publicStart()) revert AllowlistOnly();
        _mintFor(_wallet(), to, quantity);
    }

    /// @notice For a wallet on the allowlist: from mintStart, with `proof` its Merkle proof. 1 in
    ///         the first hour, up to 2 in all by the end of the second; in the public sale it
    ///         works like mint.
    function allowlistMint(address to, uint256 quantity, bytes32[] calldata proof) external payable moneyLock {
        if (block.timestamp < mintStart) revert NotStarted();
        address wallet = _wallet();
        if (!onAllowlist(wallet, proof)) revert NotOnAllowlist();
        _mintFor(wallet, to, quantity);
    }

    /// @notice When the public sale opens: after the allowlist hour and the overflow hour.
    function publicStart() public view returns (uint256) {
        return mintStart + ALLOWLIST_TIME + OVERFLOW_TIME;
    }

    /// @notice How many Boys `wallet` may have minted in all, counting what it can mint now: in
    ///         the first hour 1; in the second 2 (allowlist only, see allowlistMint); then
    ///         MAX_PER_WALLET. 0 outside the sale.
    function capFor(address) public view returns (uint256) {
        if (block.timestamp < mintStart || block.timestamp >= mintEnd) return 0;
        if (block.timestamp < mintStart + ALLOWLIST_TIME) return FIRST_HOUR_CAP;
        if (block.timestamp < publicStart()) return ALLOWLIST_CAP;
        return MAX_PER_WALLET;
    }

    /// @notice Whether `wallet` is on the allowlist, given its Merkle proof.
    function onAllowlist(address wallet, bytes32[] calldata proof) public view returns (bool) {
        if (allowlistRoot == 0) return false;
        return MerkleProof.verifyCalldata(proof, allowlistRoot, keccak256(bytes.concat(keccak256(abi.encode(wallet)))));
    }

    /// Per wallet: the account that sent the transaction, or a Seal minting as one of its own
    /// signed actions, so Seals served by one relayer don't share the relayer's cap.
    function _wallet() internal view returns (address) {
        return sealFactory.isSeal(msg.sender) ? msg.sender : tx.origin;
    }

    function _mintFor(address wallet, address to, uint256 quantity) internal {
        if (block.timestamp >= mintEnd) revert SaleOver();
        if (quantity == 0) revert BadQuantity();
        uint256 minted = mintedBy[wallet] + quantity;
        if (minted > capFor(wallet)) revert WalletLimit();
        uint256 first = totalMinted + 1;
        uint256 last = first + quantity - 1;
        if (last > MAX_SUPPLY) revert SoldOut();
        if (msg.value != PRICE * quantity) revert WrongPayment();
        if (to == sealFactory.implementation()) revert BadRecipient();

        mintedBy[wallet] = minted;
        totalMinted = last;
        for (uint256 id = first; id <= last; ++id) {
            _safeMint(to, id);
        }
    }

    /// @notice Send the sale money to the treasury. Anyone can call it; it can only go there.
    function withdraw() external moneyLock {
        uint256 amount = address(this).balance - proceedsOwed;
        if (amount == 0) revert NothingToWithdraw();
        (bool ok,) = treasury.call{value: amount}("");
        if (!ok) revert PayFailed();
        emit Withdrawn(amount);
    }

    // ------------------------------------------------------------------ reveal

    /// @notice Once the sale is over (sold out or mintEnd passed), anyone can schedule the reveal
    ///         REVEAL_DELAY blocks ahead. If nobody reveals within 256 blocks of that, it can be
    ///         scheduled again.
    function startReveal() external {
        if (revealSeed != 0) revert AlreadyRevealed();
        if (totalMinted < MAX_SUPPLY && block.timestamp < mintEnd) revert SaleNotOver();
        if (revealBlock != 0 && block.number <= revealBlock + 256) revert RevealPending();
        uint256 b = block.number + REVEAL_DELAY;
        revealBlock = b;
        emit RevealScheduled(b);
    }

    /// @notice Anyone can reveal once the scheduled block has passed. Its hash decides which Boy gets
    ///         which of the art's 512 combinations.
    function reveal() external {
        uint256 b = revealBlock;
        if (revealSeed != 0) revert AlreadyRevealed();
        if (b == 0 || block.number <= b) revert TooEarly();
        bytes32 h = blockhash(b);
        if (h == 0) revert RevealMissed();
        bytes32 seed = keccak256(abi.encode(h, address(this)));
        revealSeed = seed;
        emit Revealed(seed);
        emit BatchMetadataUpdate(1, MAX_SUPPLY);
    }

    // ------------------------------------------------------------------ built-in listings

    /// @notice List a Boy at a fixed price. Only its owner can; for a sealed Boy that is a
    ///         Seal-signed action. The listing ends when the Boy moves, at `expiry`, or on cancel.
    ///         A Seal's listing also ends when the Seal changes a key or its backup key sounds the
    ///         alarm (both move the Seal's epoch), and can't be bought while
    ///         the Seal's main verifier is not trusted (so a freeze stops forged listings too).
    ///         A listing made before the reveal was priced blind: it ends as soon as the reveal is
    ///         scheduled, before anyone can work out which art the Boy gets. Nothing can be listed
    ///         between scheduling and the reveal itself.
    ///         `blind` is what the seller priced for: true before the reveal, false after it. It must
    ///         match when the listing is made. A Seal's listing can be signed days before it runs
    ///         (a main-key order waits in the box), so without it an order signed blind could run
    ///         after the reveal and list the Boy at its blind price as an ordinary listing, for
    ///         anyone who has seen its art to buy (audit run 3, QB-22). Such an order now never runs.
    function list(uint256 id, uint256 price, uint256 expiry, bool blind) external {
        if (msg.sender != _requireOwned(id)) revert NotOwner();
        if (blind != (revealSeed == 0)) revert RevealChanged();
        if (blind && revealBlock != 0) revert RevealPending();
        if (price == 0 || price > type(uint96).max) revert BadPrice();
        if (expiry <= block.timestamp || expiry > type(uint64).max) revert BadExpiry();
        uint64 sealEpoch = sealFactory.isSeal(msg.sender) ? Seal(payable(msg.sender)).epoch() : 0;
        listings[id] = Listing(msg.sender, uint96(price), uint64(expiry), sealEpoch, blind);
        emit Listed(id, msg.sender, price, expiry);
    }

    function cancelListing(uint256 id) external {
        if (listings[id].seller == address(0)) revert NotListed();
        if (msg.sender != listings[id].seller) revert NotOwner();
        delete listings[id];
        emit ListingCancelled(id);
    }

    /// @notice Buy a listed Boy at exactly its price and send it to `to` (a Seal keeps it sealed).
    ///         The fee (feeOf: 10% of the price) goes to the fee splitter and the rest to the
    ///         seller at once; if paying the seller fails, their part waits in proceedsOf.
    ///         The Boy moves and the seller is paid (or their part is set aside for them) before
    ///         `to` is asked whether it takes ERC-721 tokens, which is the first time any code of the
    ///         buyer's can run. So the price is never in the contract unaccounted while the buyer's
    ///         code runs, and withdraw() can't sweep it to the treasury (audit run 2, QB-5).
    function buy(uint256 id, address to) external payable moneyLock {
        Listing memory l = listings[id];
        if (l.seller == address(0)) revert NotListed();
        if (block.timestamp > l.expiry) revert ListingExpired();
        if (l.blind && revealBlock != 0) revert ListingExpired();
        if (msg.value != l.price) revert WrongPayment();
        if (to == sealFactory.implementation()) revert BadRecipient();
        if (sealFactory.isSeal(l.seller)) {
            Seal seal = Seal(payable(l.seller));
            if (seal.epoch() != l.sealEpoch) revert ListingExpired();
            if (!seal.isProtected()) revert ListingPaused();
        }
        uint256 fee = feeOf(msg.value);
        uint256 toSeller = msg.value - fee;
        delete listings[id];
        _transfer(l.seller, to, id);
        if (fee != 0) {
            (bool sent,) = address(royaltySplitter).call{value: fee}(""); // it takes any ETH
            if (!sent) revert PayFailed();
        }
        (bool ok,) = payable(l.seller).call{value: toSeller, gas: SELLER_GAS}("");
        if (!ok) {
            proceedsOf[l.seller] += toSeller;
            proceedsOwed += toSeller;
        }
        emit Sold(id, l.seller, to, msg.value);
        ERC721Utils.checkOnERC721Received(msg.sender, l.seller, to, id, "");
    }

    /// @notice The collection's fee on a sale at `price`: FEE_PERCENT of it, rounded down.
    function feeOf(uint256 price) public pure returns (uint256) {
        return Math.mulDiv(price, FEE_PERCENT, 100);
    }

    /// @notice EIP-2981: what other marketplaces are asked to pay, and to whom (the fee splitter),
    ///         for any Boy. Paying it is up to them.
    function royaltyInfo(uint256, uint256 salePrice) external view returns (address, uint256) {
        return (address(royaltySplitter), feeOf(salePrice));
    }

    function claimProceeds() external moneyLock {
        uint256 amount = proceedsOf[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        proceedsOf[msg.sender] = 0;
        proceedsOwed -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert PayFailed();
    }

    // ------------------------------------------------------------------ approvals for Boys in Seals

    /// @dev For a Boy in a Seal, only the Seal can approve, and the approval lasts for that one
    ///      signed action: it is kept in transient storage with the Seal's run counter, which goes
    ///      up before each action's calls run, so it is dead in any later action, even in the same
    ///      transaction.
    function approve(address to, uint256 id) public override(ERC721, IERC721) {
        address owner = _requireOwned(id);
        if (!sealFactory.isSeal(owner)) {
            super.approve(to, id);
            return;
        }
        if (msg.sender != owner) revert ERC721InvalidApprover(msg.sender);
        _tstore(_tokenSlot(id), uint256(uint160(to)) | (_action(owner) << 160));
        emit Approval(owner, to, id);
    }

    /// @dev A Seal's operator approvals are transient and honoured only during the action that
    ///      gave them (see approve).
    function setApprovalForAll(address operator, bool approved) public override(ERC721, IERC721) {
        if (!sealFactory.isSeal(msg.sender)) {
            super.setApprovalForAll(operator, approved);
            return;
        }
        if (operator == address(0)) revert ERC721InvalidOperator(operator);
        _tstore(_operatorSlot(msg.sender, operator), approved ? _action(msg.sender) : 0);
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function getApproved(uint256 id) public view override(ERC721, IERC721) returns (address) {
        address owner = _requireOwned(id);
        if (!sealFactory.isSeal(owner)) return super.getApproved(id);
        if (!Seal(payable(owner)).executing()) return address(0);
        uint256 t = _tload(_tokenSlot(id));
        return t >> 160 == _action(owner) ? address(uint160(t)) : address(0);
    }

    function isApprovedForAll(address owner, address operator) public view override(ERC721, IERC721) returns (bool) {
        if (!sealFactory.isSeal(owner)) return super.isApprovedForAll(owner, operator);
        return Seal(payable(owner)).executing() && _tload(_operatorSlot(owner, operator)) == _action(owner);
    }

    function _isAuthorized(address owner, address spender, uint256 id) internal view override returns (bool) {
        if (!sealFactory.isSeal(owner)) return super._isAuthorized(owner, spender, id);
        if (spender == owner) return true;
        if (spender == address(0) || !Seal(payable(owner)).executing()) return false;
        uint256 action = _action(owner);
        return _tload(_operatorSlot(owner, spender)) == action
            || _tload(_tokenSlot(id)) == (uint256(uint160(spender)) | (action << 160));
    }

    /// @dev Which signed action a Seal is in: its run counter, which is at least 1 while it
    ///      executes (it goes up before the calls run), so a stored 0 never matches.
    function _action(address seal) internal view returns (uint256) {
        return Seal(payable(seal)).runs();
    }

    // ------------------------------------------------------------------ sealing and metadata

    /// @notice True while the Boy's owner is a Seal made by the Seal factory and that Seal's main
    ///         verifier is trusted. This describes where the Boy is now, not a permanent trait.
    function isSealed(uint256 id) public view returns (bool) {
        return _inTrustedSeal(_requireOwned(id));
    }

    function tokenURI(uint256 id) public view override returns (string memory) {
        address holder = _requireOwned(id);
        bool inSeal = _inTrustedSeal(holder);
        return renderer.tokenURI(id, revealSeed, inSeal);
    }

    /// @notice Ask marketplaces to redraw every Boy, e.g. after a verifier is frozen. Anyone can
    ///         call it; it only emits an event.
    function refreshMetadata() external {
        emit BatchMetadataUpdate(1, MAX_SUPPLY);
    }

    function _inTrustedSeal(address holder) internal view returns (bool) {
        return sealFactory.isSeal(holder) && Seal(payable(holder)).isProtected();
    }

    function _update(address to, uint256 id, address auth) internal override returns (address from) {
        from = super._update(to, id, auth);
        _tstore(_tokenSlot(id), 0);
        if (listings[id].seller != address(0)) {
            delete listings[id];
            emit ListingCancelled(id);
        }
        bool fromSeal = from != address(0) && sealFactory.isSeal(from);
        bool toSeal = to != address(0) && sealFactory.isSeal(to);
        if (fromSeal) emit Unsealed(id, from);
        if (toSeal) emit Sealed(id, to);
        if (fromSeal || toSeal) emit MetadataUpdate(id);
    }

    function supportsInterface(bytes4 interfaceId) public view override(ERC721, IERC165) returns (bool) {
        return interfaceId == bytes4(0x49064906) || interfaceId == type(IERC2981).interfaceId
            || super.supportsInterface(interfaceId);
    }

    // ------------------------------------------------------------------ transient storage

    function _tokenSlot(uint256 id) internal pure returns (bytes32) {
        return keccak256(abi.encode(TOKEN_APPROVAL_TAG, id));
    }

    function _operatorSlot(address owner, address operator) internal pure returns (bytes32) {
        return keccak256(abi.encode(OPERATOR_TAG, owner, operator));
    }

    function _tstore(bytes32 slot, uint256 value) internal {
        assembly ("memory-safe") {
            tstore(slot, value)
        }
    }

    function _tload(bytes32 slot) internal view returns (uint256 value) {
        assembly ("memory-safe") {
            value := tload(slot)
        }
    }
}
