// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {IERC4906} from "@openzeppelin/contracts/interfaces/IERC4906.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {SealFactory} from "./seal/SealFactory.sol";
import {Seal} from "./seal/Seal.sol";
import {IQuantumBoysCanary} from "./interfaces/IQuantumBoysCanary.sol";
import {IQuantumBoysRenderer} from "./interfaces/IQuantumBoysRenderer.sol";

/// @title  Quantum Boys
/// @notice 512 Boys at 0.015 ETH. A Boy is "sealed" while it sits in a Seal (a wallet that only
///         moves on a post-quantum signature). Sealed Boys show their colour and a crystal drawn
///         from the Seal's key; unsealed Boys stay grey and dormant.
///
///         Money: for every Boy sold, 1/512 ETH is owed to the Quantum Boys Canary, so a sellout
///         sends it exactly 1 ETH. Everything else goes to the treasury. Anyone can trigger both
///         payments; nobody can redirect them.
///
///         There is no owner. The sale settings, renderer, canary and treasury are fixed at deploy.
contract QuantumBoys is ERC721, IERC4906 {
    uint256 public constant MAX_SUPPLY = 512;
    uint256 public constant PRICE = 0.015 ether;
    uint256 public constant CANARY_CUT = 1 ether / MAX_SUPPLY; // 0.001953125 ETH per Boy
    uint256 public constant MAX_PER_TX = 10;
    uint256 internal constant ALL_RUNGS = 0xF;

    SealFactory public immutable sealFactory;
    address public immutable canary;
    IQuantumBoysRenderer public immutable renderer;
    address payable public immutable treasury;
    uint256 public immutable mintStart;

    uint256 public totalMinted;
    uint256 public canaryOwed; // sale money reserved for the canary, not yet sent
    mapping(uint256 id => bytes32) public seedOf;

    event Sealed(uint256 indexed id, address indexed seal);
    event Unsealed(uint256 indexed id, address indexed seal);
    event CanaryFunded(uint256 amount);
    event CanaryClosed(uint256 amountToTreasury);
    event Withdrawn(uint256 amount);

    error ZeroAddress();
    error NotStarted();
    error BadQuantity();
    error SoldOut();
    error WrongPayment();
    error CanaryRefused();
    error NothingToWithdraw();
    error PayFailed();

    constructor(
        SealFactory sealFactory_,
        address canary_,
        IQuantumBoysRenderer renderer_,
        address payable treasury_,
        uint256 mintStart_
    ) ERC721("Quantum Boys", "QBOY") {
        if (
            address(sealFactory_) == address(0) || canary_ == address(0) || address(renderer_) == address(0)
                || treasury_ == address(0)
        ) revert ZeroAddress();
        sealFactory = sealFactory_;
        canary = canary_;
        renderer = renderer_;
        treasury = treasury_;
        mintStart = mintStart_;
    }

    // ------------------------------------------------------------------ sale

    /// @notice Mint `quantity` Boys to `to`. Minting straight into a Seal mints them sealed.
    function mint(address to, uint256 quantity) external payable {
        if (block.timestamp < mintStart) revert NotStarted();
        if (quantity == 0 || quantity > MAX_PER_TX) revert BadQuantity();
        uint256 first = totalMinted + 1;
        if (first + quantity - 1 > MAX_SUPPLY) revert SoldOut();
        if (msg.value != PRICE * quantity) revert WrongPayment();

        totalMinted += quantity;
        canaryOwed += CANARY_CUT * quantity;
        for (uint256 id = first; id < first + quantity; ++id) {
            // Traits only. prevrandao can be nudged by a block proposer; that is accepted for art.
            seedOf[id] = keccak256(abi.encode(block.prevrandao, id, to));
            _mint(to, id);
        }
    }

    /// @notice Send the canary what it is owed. Reverts if the canary refuses, unless every rung
    ///         has already fallen; then the canary is closed and its share goes to the treasury.
    function fundCanary() external {
        if (!_fundCanary()) revert CanaryRefused();
    }

    /// @notice Pay the canary first, then send the rest to the treasury. If the canary refuses
    ///         (it should not), its share stays reserved here and the treasury still gets paid.
    function withdraw() external {
        _fundCanary();
        uint256 amount = address(this).balance - canaryOwed;
        if (amount == 0) revert NothingToWithdraw();
        (bool ok,) = treasury.call{value: amount}("");
        if (!ok) revert PayFailed();
        emit Withdrawn(amount);
    }

    function _fundCanary() internal returns (bool) {
        uint256 owed = canaryOwed;
        if (owed == 0) return true;
        canaryOwed = 0;
        (bool ok,) = canary.call{value: owed}("");
        if (ok) {
            emit CanaryFunded(owed);
            return true;
        }
        if (_canaryFallen() == ALL_RUNGS) {
            emit CanaryClosed(owed);
            return true;
        }
        canaryOwed = owed;
        return false;
    }

    function _canaryFallen() internal view returns (uint256) {
        try IQuantumBoysCanary(canary).fallenMask() returns (uint256 mask) {
            return mask;
        } catch {
            return 0;
        }
    }

    // ------------------------------------------------------------------ sealing

    /// @notice True while the Boy's owner is a Seal made by the Seal factory.
    function isSealed(uint256 id) public view returns (bool) {
        return sealFactory.isSeal(_requireOwned(id));
    }

    function tokenURI(uint256 id) public view override returns (string memory) {
        address holder = _requireOwned(id);
        bool inSeal = sealFactory.isSeal(holder);
        bytes32 sealKey = inSeal ? Seal(payable(holder)).keyHash() : bytes32(0);
        return renderer.tokenURI(id, seedOf[id], inSeal, sealKey, _canaryFallen());
    }

    /// @notice Ask marketplaces to redraw every Boy, e.g. after a canary rung falls or a Seal
    ///         changes its key. Anyone can call it; it only emits an event.
    function refreshMetadata() external {
        emit BatchMetadataUpdate(1, MAX_SUPPLY);
    }

    function _update(address to, uint256 id, address auth) internal override returns (address from) {
        from = super._update(to, id, auth);
        bool fromSeal = from != address(0) && sealFactory.isSeal(from);
        bool toSeal = to != address(0) && sealFactory.isSeal(to);
        if (fromSeal) emit Unsealed(id, from);
        if (toSeal) emit Sealed(id, to);
        if (fromSeal || toSeal) emit MetadataUpdate(id);
    }

    function supportsInterface(bytes4 interfaceId) public view override(ERC721, IERC165) returns (bool) {
        return interfaceId == bytes4(0x49064906) || super.supportsInterface(interfaceId);
    }
}
