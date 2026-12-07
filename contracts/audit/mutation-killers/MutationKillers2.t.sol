// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {MockPQVerifier, AlwaysTrueVerifier, RevertingVerifier} from "./mocks/MockPQVerifier.sol";

/// A contract that is not a Seal but answers keyHash(), like a fake Seal would.
contract KFakeSeal {
    function keyHash() external pure returns (bytes32) {
        return keccak256("fake");
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }
}

contract MutationKillers2 is Base {
    Seal seal;

    function setUp() public override {
        super.setUp();
        seal = _aliceSeal();
    }

    // ------------------------------------------------------------ golden digests
    // What an off-chain signer computes. Pinning these kills every "drop a field" mutant at once.

    function test_kill_golden_executeDigest() public view {
        Seal.Call[] memory c = _call(address(0xBEEF), 1, hex"1234");
        bytes32 want = keccak256(
            abi.encode(
                keccak256("QB-SEAL-v1:execute"), block.chainid, address(seal), uint256(7), keccak256(abi.encode(c)),
                uint256(1000), uint256(5)
            )
        );
        assertEq(seal.executeDigest(c, 1000, 5, 7), want);
    }

    function test_kill_golden_otherDigests() public view {
        bytes32 h = keccak256("h");
        assertEq(seal.erc1271Digest(h), keccak256(abi.encode(keccak256("QB-SEAL-v1:erc1271"), block.chainid, address(seal), h)));
        assertEq(
            seal.recoveryDigest(h, 3),
            keccak256(abi.encode(keccak256("QB-SEAL-v1:recover"), block.chainid, address(seal), uint256(3), h))
        );
        assertEq(seal.possessionDigest(h), keccak256(abi.encode(keccak256("QB-SEAL-v1:possession"), block.chainid, address(seal), h)));
    }

    function test_kill_golden_factory() public view {
        bytes32 kh = keccak256("k");
        bytes32 bh = keccak256("b");
        address predicted = Clones.predictDeterministicAddress(
            factory.implementation(), keccak256(abi.encode(kh, SLH, bh)), address(factory)
        );
        assertEq(factory.sealAddress(kh, SLH, bh), predicted);
        assertEq(
            factory.createDigest(kh, SLH, bh),
            keccak256(abi.encode(keccak256("QB-SEAL-v1:create"), block.chainid, address(factory), predicted, kh, SLH, bh))
        );
    }

    // ------------------------------------------------------------ art

    /// kills Q24: a Boy held by a non-Seal contract that answers keyHash() must render unsealed
    function test_kill_tokenURI_fakeSealRendersDormant() public {
        KFakeSeal fake = new KFakeSeal();
        _mint(alice, 1);
        vm.prank(alice);
        boys.transferFrom(alice, address(fake), 1);
        assertEq(boys.tokenURI(1), renderer.tokenURI(1, boys.seedOf(1), false, bytes32(0), 0));
    }

    // ------------------------------------------------------------ registry constructor
    // The project's test_constructor_rejectsBadVerifiers / rejectsDuplicatesAndMismatch stop at
    // their first case under forge 1.8 defaults. Deploying through an external call fixes that.

    function deployRegistry(uint8[] memory a, address[] memory v, VerifierRegistry.KnownAnswer[] memory k)
        external
        returns (VerifierRegistry)
    {
        return new VerifierRegistry(a, v, k);
    }

    function _one(uint8 alg, address v, VerifierRegistry.KnownAnswer memory k)
        internal
        pure
        returns (uint8[] memory a, address[] memory vs, VerifierRegistry.KnownAnswer[] memory ks)
    {
        a = new uint8[](1);
        a[0] = alg;
        vs = new address[](1);
        vs[0] = v;
        ks = new VerifierRegistry.KnownAnswer[](1);
        ks[0] = k;
    }

    function _rejects(uint8 alg, address v, VerifierRegistry.KnownAnswer memory k, bytes memory err) internal {
        (uint8[] memory a, address[] memory vs, VerifierRegistry.KnownAnswer[] memory ks) = _one(alg, v, k);
        vm.expectRevert(err);
        this.deployRegistry(a, vs, ks);
    }

    function test_kill_ctor_everyCaseRuns() public {
        VerifierRegistry.KnownAnswer memory k = _kat(falcon);
        bytes memory fk = abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON);
        _rejects(FALCON, address(new AlwaysTrueVerifier()), k, fk);
        _rejects(FALCON, address(new RevertingVerifier()), k, fk);
        _rejects(FALCON, makeAddr("no code"), k, fk);
        _rejects(FALCON, address(new MockPQVerifier("wrong scheme")), k, fk);
        _rejects(0, address(falcon), k, abi.encodeWithSelector(VerifierRegistry.BadAlgorithm.selector));

        VerifierRegistry.KnownAnswer memory noMsg = _kat(falcon); // fresh copy: memory structs alias
        noMsg.message = "";
        _rejects(FALCON, address(falcon), noMsg, fk);
        VerifierRegistry.KnownAnswer memory shortSig = _kat(falcon);
        shortSig.signature = hex"01";
        _rejects(FALCON, address(falcon), shortSig, fk);

        uint8[] memory a2 = new uint8[](2);
        a2[0] = FALCON;
        a2[1] = SLH;
        address[] memory v1 = new address[](1);
        v1[0] = address(falcon);
        address[] memory v2 = new address[](2);
        v2[0] = address(falcon);
        v2[1] = address(slh);
        VerifierRegistry.KnownAnswer[] memory k1 = new VerifierRegistry.KnownAnswer[](1);
        k1[0] = k;
        VerifierRegistry.KnownAnswer[] memory k2 = new VerifierRegistry.KnownAnswer[](2);
        k2[0] = k;
        k2[1] = _kat(slh);
        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        this.deployRegistry(a2, v2, k1);
        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        this.deployRegistry(a2, v1, k2);
        assertTrue(address(this.deployRegistry(a2, v2, k2)) != address(0)); // and the good case works
    }
}
