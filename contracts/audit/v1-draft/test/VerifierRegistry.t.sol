// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "./Base.t.sol";
import {Seal} from "../src/seal/Seal.sol";
import {VerifierRegistry} from "../src/seal/VerifierRegistry.sol";
import {MockPQVerifier, AlwaysTrueVerifier, RevertingVerifier} from "./mocks/MockPQVerifier.sol";

contract VerifierRegistryTest is Base {
    Seal council; // the governor: a Seal, so governance itself needs a post-quantum signature
    bytes councilPk = bytes("council falcon");

    function setUp() public override {
        super.setUp();
        council = _sealFor(councilPk, bytes("council backup"));
        registry.setGovernor(address(council));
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

    function _propose(uint8 alg, address next, VerifierRegistry.KnownAnswer memory k) internal {
        _exec(council, councilPk, _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (alg, next, k))), 0);
    }

    function _empty() internal pure returns (VerifierRegistry.KnownAnswer memory k) {}

    // ------------------------------------------------------------ setup checks

    function test_constructor_rejectsBadVerifiers() public {
        VerifierRegistry.KnownAnswer memory k = _kat(falcon);
        (uint8[] memory a, address[] memory v, VerifierRegistry.KnownAnswer[] memory ks) =
            _one(FALCON, address(new AlwaysTrueVerifier()), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        new VerifierRegistry(a, v, ks);

        (a, v, ks) = _one(FALCON, address(new RevertingVerifier()), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        new VerifierRegistry(a, v, ks);

        (a, v, ks) = _one(FALCON, makeAddr("no code"), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        new VerifierRegistry(a, v, ks);

        (a, v, ks) = _one(FALCON, address(new MockPQVerifier("wrong scheme")), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        new VerifierRegistry(a, v, ks);

        (a, v, ks) = _one(0, address(falcon), k);
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector);
        new VerifierRegistry(a, v, ks);
    }

    function test_constructor_rejectsDuplicatesAndMismatch() public {
        uint8[] memory a = new uint8[](2);
        a[0] = FALCON;
        a[1] = FALCON;
        address[] memory v = new address[](2);
        v[0] = address(falcon);
        v[1] = address(falcon);
        VerifierRegistry.KnownAnswer[] memory ks = new VerifierRegistry.KnownAnswer[](2);
        ks[0] = _kat(falcon);
        ks[1] = _kat(falcon);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.DuplicateAlgorithm.selector, FALCON));
        new VerifierRegistry(a, v, ks);

        VerifierRegistry.KnownAnswer[] memory short = new VerifierRegistry.KnownAnswer[](1);
        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        new VerifierRegistry(a, v, short);
    }

    function test_verify_neverReverts() public view {
        assertFalse(registry.verify(MLDSA, "pk", "m", "sig")); // no verifier
        assertFalse(registry.verify(FALCON, "pk", "m", "")); // garbage
    }

    // ------------------------------------------------------------ governor

    function test_governor_setOnceByDeployerToAContract() public {
        VerifierRegistry r;
        {
            (uint8[] memory a, address[] memory v, VerifierRegistry.KnownAnswer[] memory ks) =
                _one(FALCON, address(falcon), _kat(falcon));
            r = new VerifierRegistry(a, v, ks);
        }
        vm.prank(alice);
        vm.expectRevert(VerifierRegistry.NotDeployer.selector);
        r.setGovernor(address(council));
        vm.expectRevert(VerifierRegistry.GovernorMustBeContract.selector);
        r.setGovernor(alice);
        r.setGovernor(address(council));
        vm.expectRevert(VerifierRegistry.GovernorAlreadySet.selector);
        r.setGovernor(address(council));
    }

    function test_onlyGovernorProposes() public {
        MockPQVerifier next = new MockPQVerifier("falcon");
        vm.prank(alice);
        vm.expectRevert(VerifierRegistry.NotGovernor.selector);
        registry.propose(FALCON, address(next), _empty());
        vm.expectRevert(VerifierRegistry.NotGovernor.selector);
        registry.cancel(FALCON);
    }

    // ------------------------------------------------------------ swapping a verifier

    /// The precompile path: a new Falcon verifier that accepts the same signatures takes over after
    /// 30 days, and existing Seals keep working without any change.
    function test_swapVerifier_afterTimelock() public {
        MockPQVerifier precompile = new MockPQVerifier("falcon");
        _propose(FALCON, address(precompile), _empty());

        vm.expectRevert(VerifierRegistry.TooEarly.selector);
        registry.activate(FALCON);

        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.prank(bob); // anyone can switch it on once the wait is over
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), address(precompile));

        Seal s = _aliceSeal();
        _exec(s, alicePk, _call(bob, 0, ""), 0);
        assertEq(s.nonce(), 1);
    }

    function test_swapVerifier_mustPassKnownAnswer() public {
        address[3] memory bad =
            [address(new AlwaysTrueVerifier()), address(new RevertingVerifier()), address(new MockPQVerifier("x"))];
        for (uint256 i; i < 3; ++i) {
            Seal.Call[] memory calls = _call(
                address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (FALCON, bad[i], _kat(falcon)))
            );
            uint256 deadline = vm.getBlockTimestamp() + 1 hours;
            bytes memory sig = _signExec(council, councilPk, calls, deadline, 0);
            vm.expectRevert(
                abi.encodeWithSelector(
                    Seal.CallFailed.selector,
                    0,
                    abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON)
                )
            );
            council.execute(calls, deadline, 0, councilPk, sig);
        }
    }

    function test_cancel() public {
        _propose(FALCON, address(new MockPQVerifier("falcon")), _empty());
        _exec(council, councilPk, _call(address(registry), 0, abi.encodeCall(VerifierRegistry.cancel, (FALCON))), 0);
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.expectRevert(VerifierRegistry.NothingPending.selector);
        registry.activate(FALCON);
        assertEq(registry.verifierOf(FALCON), address(falcon));
    }

    /// Adding a third family later (ML-DSA-87): it brings its own known answer.
    function test_addNewAlgorithm() public {
        MockPQVerifier mldsa = new MockPQVerifier("ml-dsa-87");
        _propose(MLDSA, address(mldsa), _kat(mldsa));
        vm.warp(vm.getBlockTimestamp() + 30 days);
        registry.activate(MLDSA);
        assertEq(registry.verifierOf(MLDSA), address(mldsa));
        assertEq(registry.knownAnswer(MLDSA).signature, _kat(mldsa).signature);

        // Seals can now use it as a backup.
        bytes32 bh = keccak256("ml-dsa backup");
        _exec(council, councilPk, _call(address(council), 0, abi.encodeCall(Seal.setBackup, (MLDSA, bh))), 0);
        assertEq(council.backupAlg(), MLDSA);
    }

    function test_newAlgorithm_needsAKnownAnswer() public {
        MockPQVerifier mldsa = new MockPQVerifier("ml-dsa-87");
        Seal.Call[] memory calls =
            _call(address(registry), 0, abi.encodeCall(VerifierRegistry.propose, (MLDSA, address(mldsa), _empty())));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes memory sig = _signExec(council, councilPk, calls, deadline, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                Seal.CallFailed.selector, 0, abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, MLDSA)
            )
        );
        council.execute(calls, deadline, 0, councilPk, sig);
    }
}
