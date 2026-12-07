// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Base} from "../Base.t.sol";
import {VerifierRegistry} from "../../src/seal/VerifierRegistry.sol";
import {MockPQVerifier, AlwaysTrueVerifier, RevertingVerifier} from "../mocks/MockPQVerifier.sol";

/// PoC for "vacuous-registry-constructor-tests".
///
/// With forge 1.8.4 defaults (dynamic_test_linking = true), `new VerifierRegistry(...)` written
/// directly in a test body is executed as the cheatcode VM::deployCode. When that deploy reverts
/// right after vm.expectRevert, the revert propagates out of the whole test function, forge
/// matches it against the pending expectRevert, and the test is marked PASS. Every line after the
/// first expected constructor revert is dead code.
///
/// test_poc_1 and test_poc_2 PASS only while the problem exists (they end in statements that must
/// fail if reached). test_poc_3 is the sound replacement (deploy through an external wrapper): it
/// reaches its last line and passes before and after the fix.
contract VacuousRegistryConstructorTestsPoC is Base {
    uint256 public casesReached;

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

    /// Exact mirror of test_constructor_rejectsDuplicatesAndMismatch (test/VerifierRegistry.t.sol:64)
    /// with an impossible assertion appended. It PASSES: the LengthMismatch case never runs.
    function test_poc_1_mismatchCaseIsDeadCode() public {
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

        // ---- never executed while the problem exists ----
        VerifierRegistry.KnownAnswer[] memory short = new VerifierRegistry.KnownAnswer[](1);
        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        new VerifierRegistry(a, v, short);
        assertTrue(false, "unreachable: if this fails, the original test is no longer vacuous");
    }

    /// Mirror of test_constructor_rejectsBadVerifiers (test/VerifierRegistry.t.sol:40) where every
    /// later case is replaced by a deliberately WRONG expectation: a perfectly valid registry is
    /// "expected" to revert with BadAlgorithm. It still PASSES, because only the first case runs.
    /// So the RevertingVerifier, codeless, wrong-scheme and alg==0 cases in the real test are never
    /// checked: a constructor that accepted all of them would stay green.
    function test_poc_2_laterCasesAreNeverChecked() public {
        VerifierRegistry.KnownAnswer memory k = _kat(falcon);
        (uint8[] memory a, address[] memory v, VerifierRegistry.KnownAnswer[] memory ks) =
            _one(FALCON, address(new AlwaysTrueVerifier()), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        new VerifierRegistry(a, v, ks);

        // ---- never executed while the problem exists ----
        (a, v, ks) = _one(FALCON, address(falcon), k); // a valid config: does NOT revert
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector); // wrong on purpose
        new VerifierRegistry(a, v, ks);
    }

    // ------------------------------------------------------------ the sound version

    function deployRegistry(uint8[] memory a, address[] memory v, VerifierRegistry.KnownAnswer[] memory k)
        external
        returns (address)
    {
        return address(new VerifierRegistry(a, v, k));
    }

    /// Every case runs (the external call frame absorbs the deploy revert), and the last line is
    /// reached. Against the current src it passes, so the constructor itself is correct; only the
    /// existing tests fail to check it.
    function test_poc_3_soundVersionRunsEveryCase() public {
        VerifierRegistry.KnownAnswer memory k = _kat(falcon);
        uint8[] memory a;
        address[] memory v;
        VerifierRegistry.KnownAnswer[] memory ks;

        (a, v, ks) = _one(FALCON, address(new AlwaysTrueVerifier()), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        this.deployRegistry(a, v, ks);
        casesReached++;

        (a, v, ks) = _one(FALCON, address(new RevertingVerifier()), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        this.deployRegistry(a, v, ks);
        casesReached++;

        (a, v, ks) = _one(FALCON, makeAddr("no code"), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        this.deployRegistry(a, v, ks);
        casesReached++;

        (a, v, ks) = _one(FALCON, address(new MockPQVerifier("wrong scheme")), k);
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.FailedKnownAnswer.selector, FALCON));
        this.deployRegistry(a, v, ks);
        casesReached++;

        (a, v, ks) = _one(0, address(falcon), k);
        vm.expectRevert(VerifierRegistry.BadAlgorithm.selector);
        this.deployRegistry(a, v, ks);
        casesReached++;

        a = new uint8[](2);
        a[0] = FALCON;
        a[1] = FALCON;
        v = new address[](2);
        v[0] = address(falcon);
        v[1] = address(falcon);
        ks = new VerifierRegistry.KnownAnswer[](2);
        ks[0] = k;
        ks[1] = k;
        vm.expectRevert(abi.encodeWithSelector(VerifierRegistry.DuplicateAlgorithm.selector, FALCON));
        this.deployRegistry(a, v, ks);
        casesReached++;

        VerifierRegistry.KnownAnswer[] memory short = new VerifierRegistry.KnownAnswer[](1);
        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        this.deployRegistry(a, v, short); // verifiers.length == 2, knownAnswers.length == 1
        casesReached++;

        uint8[] memory a1 = new uint8[](1);
        a1[0] = FALCON;
        VerifierRegistry.KnownAnswer[] memory ks1 = new VerifierRegistry.KnownAnswer[](1);
        ks1[0] = k;
        vm.expectRevert(VerifierRegistry.LengthMismatch.selector);
        this.deployRegistry(a1, v, ks1); // algs.length == knownAnswers.length == 1, verifiers.length == 2
        casesReached++;

        assertEq(casesReached, 8, "every constructor case was actually checked");
    }
}
