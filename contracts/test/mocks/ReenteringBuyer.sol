// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {QuantumBoys} from "../../src/QuantumBoys.sol";

/// A buyer contract that, when the Boy it bought arrives, tries to send the sale price to the
/// treasury (withdraw) and to claim proceeds: audit run 2, QB-5. It records what each attempt
/// returned. With `insist`, it lets a refused attempt stop the purchase.
contract ReenteringBuyer {
    QuantumBoys public immutable boys;
    bool internal insist;
    bytes4 public withdrawError;
    bytes4 public claimError;

    constructor(QuantumBoys boys_) {
        boys = boys_;
    }

    function buy(uint256 id, bool insist_) external payable {
        insist = insist_;
        boys.buy{value: msg.value}(id, address(this));
    }

    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4) {
        if (insist) boys.withdraw();
        try boys.withdraw() {}
        catch (bytes memory r) {
            withdrawError = bytes4(r);
        }
        try boys.claimProceeds() {}
        catch (bytes memory r) {
            claimError = bytes4(r);
        }
        return this.onERC721Received.selector;
    }
}
