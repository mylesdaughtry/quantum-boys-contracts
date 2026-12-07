// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";

/// Same signatures as MockPQVerifier("falcon"), but burns `burn` gas per verify like ETHFALCON.
contract HeavyFalcon is IPQVerifier {
    bytes32 public immutable domain;
    uint256 public immutable burn;

    constructor(string memory name, uint256 burn_) {
        domain = keccak256(bytes(name));
        burn = burn_;
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        uint256 start = gasleft();
        bytes32 h;
        while (start - gasleft() < burn) h = keccak256(abi.encode(h));
        bytes memory good = abi.encodePacked(keccak256(abi.encodePacked(domain, publicKey, message)), bytes8(0x5151515151515151));
        return keccak256(signature) == keccak256(good) && h != bytes32(uint256(1));
    }
}

contract ExitCostTest is Base {
    function _measure(uint256 burn) internal returns (uint256 used) {
        Seal seal = _aliceSeal();
        _mint(address(seal), 1);
        Seal.Call[] memory calls = _call(address(boys), 0, abi.encodeCall(IERC721.transferFrom, (address(seal), alice, 1)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(seal, alicePk, calls, deadline, 0);
        HeavyFalcon h = new HeavyFalcon("falcon", burn);
        vm.etch(address(falcon), address(h).code);
        uint256 g = gasleft();
        seal.execute(calls, deadline, 0, alicePk, sig);
        used = g - gasleft();
    }

    function test_exitCost_low() public {
        emit log_named_uint("unseal 1 Boy, Falcon ~1.4M", _measure(1_400_000));
    }

    function test_exitCost_high() public {
        emit log_named_uint("unseal 1 Boy, Falcon ~3.8M", _measure(3_800_000));
    }
}
