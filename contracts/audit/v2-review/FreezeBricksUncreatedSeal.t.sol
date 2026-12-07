// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {Seal} from "../../src/seal/Seal.sol";
import {SealFactory} from "../../src/seal/SealFactory.sol";
import {PQVerify} from "../../src/seal/PQVerify.sol";

/// REVIEW FINDING 3. A council freeze (or deprecation) permanently locks Boys minted into a Seal
/// address that has not been created yet, even though the holder still has both keys: the address
/// is bound to the frozen verifier and createSeal refuses untrusted verifiers.
/// Passes only while the bug exists.
contract FreezeBricksUncreatedSealTest is Base {
    function test_freezeBeforeCreate_locksBoysForever() public {
        bytes memory pk = bytes("carol falcon");
        bytes memory bpk = bytes("carol slh");
        Seal.Key memory main = _key(address(falcon), pk);
        Seal.Key memory backup = _key(address(slh), bpk);
        address predicted = factory.sealAddress(main, backup);
        _mint(predicted, 3); // "minting straight into a Seal"
        // carol pre-signs creation, but submits it after the freeze
        bytes32 d = factory.createDigest(main, backup);
        bytes memory ms = _sign(address(falcon), pk, d);
        bytes memory bs = _sign(address(slh), bpk, d);

        _freeze(address(falcon));

        vm.expectRevert(SealFactory.Untrusted.selector);
        factory.createSeal(main, pk, ms, backup, bpk, bs);
        assertEq(predicted.code.length, 0);
        assertEq(boys.balanceOf(predicted), 3, "3 Boys stuck at an address nobody can ever deploy");
    }
}
