// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title  Quantum Boys fee splitter
/// @notice Collects the collection's fee: 10% of every sale in the Boys contract's own market, and
///         the royalty other marketplaces choose to pay (EIP-2981 names this contract as the
///         receiver). Anyone can pay out what it holds: half to the treasury, half to the artist.
///         QuantumBoys makes it in its constructor; both addresses are fixed then, and nobody can
///         change them or take the money anywhere else.
///
///         It holds no accounts: whatever is in it belongs half to each, so ETH sent with only
///         2,300 gas (Solidity's `transfer`) still arrives. A token other than ETH is paid out the
///         same way (splitToken), for royalties paid in WETH.
contract RoyaltySplitter {
    using SafeERC20 for IERC20;

    bytes32 internal constant LOCK = keccak256("QuantumBoys/v2:splitter-lock"); // transient

    address payable public immutable treasury;
    address payable public immutable artist;

    /// `token` is address(0) for ETH.
    event Split(address indexed token, uint256 toTreasury, uint256 toArtist);

    error NothingToSplit();
    error PayFailed();
    error Reentrant();

    /// Paying out can't run inside a payout.
    modifier locked() {
        bytes32 slot = LOCK;
        uint256 busy;
        assembly ("memory-safe") {
            busy := tload(slot)
        }
        if (busy != 0) revert Reentrant();
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        _;
        assembly ("memory-safe") {
            tstore(slot, 0)
        }
    }

    constructor(address payable treasury_, address payable artist_) {
        treasury = treasury_;
        artist = artist_;
    }

    /// Takes any ETH and does nothing else, so it fits in 2,300 gas.
    receive() external payable {}

    /// @notice Pay out the ETH held: half to the artist, the rest (half, plus any odd wei) to the
    ///         treasury. Anyone can call it.
    function split() external locked {
        uint256 amount = address(this).balance;
        if (amount == 0) revert NothingToSplit();
        uint256 toArtist = amount / 2;
        uint256 toTreasury = amount - toArtist;
        (bool ok,) = treasury.call{value: toTreasury}("");
        if (!ok) revert PayFailed();
        (ok,) = artist.call{value: toArtist}("");
        if (!ok) revert PayFailed();
        emit Split(address(0), toTreasury, toArtist);
    }

    /// @notice The same for a token (for example WETH a marketplace paid as royalty). Anyone can
    ///         call it, for any token; it only ever moves that token's balance held here.
    function splitToken(IERC20 token) external locked {
        uint256 amount = token.balanceOf(address(this));
        if (amount == 0) revert NothingToSplit();
        uint256 toArtist = amount / 2;
        uint256 toTreasury = amount - toArtist;
        token.safeTransfer(treasury, toTreasury);
        token.safeTransfer(artist, toArtist);
        emit Split(address(token), toTreasury, toArtist);
    }
}
