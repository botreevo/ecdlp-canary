// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "./Base.t.sol";
import {CurveMath} from "../src/CurveMath.sol";
import {ExpMath} from "../src/ExpMath.sol";

contract MathHarness {
    function hashToPoint(bytes32 seed, CurveMath.Curve memory c) external view returns (uint256, uint256) {
        return CurveMath.hashToPoint(seed, c);
    }

    function isDiscreteLog(CurveMath.Curve memory c, uint256 k, uint256 x, uint256 y) external pure returns (bool) {
        return CurveMath.isDiscreteLog(c, k, x, y);
    }

    function verify(bytes32[] calldata proof, bytes32 root, CurveMath.Curve memory c) external pure returns (bool) {
        return CurveMath.verifyProof(proof, root, CurveMath.leaf(c));
    }

    function expNeg(uint256 x) external pure returns (uint256) {
        return ExpMath.expNeg(x);
    }
}

contract MathTest is Base {
    MathHarness h;

    function setUp() public override {
        super.setUp();
        h = new MathHarness();
    }

    function sizes() internal pure returns (uint256[8] memory) {
        return [uint256(32), 33, 64, 100, 127, 192, 255, 256];
    }

    function test_merkleProofs() public {
        uint256[8] memory s = sizes();
        for (uint256 i = 0; i < s.length; ++i) {
            (CurveMath.Curve memory c, bytes32[] memory proof) = curve(s[i]);
            assertTrue(h.verify(proof, root, c), "proof");
            c.b += 1; // any tampering breaks it
            assertFalse(h.verify(proof, root, c), "tampered");
        }
    }

    function test_hashToPointMatchesPython() public {
        uint256[8] memory s = sizes();
        bytes32 seed = keccak256("some round seed");
        for (uint256 i = 0; i < s.length; ++i) {
            (CurveMath.Curve memory c,) = curve(s[i]);
            (uint256 x, uint256 y) = h.hashToPoint(seed, c);
            (uint256 px, uint256 py_) =
                abi.decode(py("ffi-point", vm.toString(seed), vm.toString(s[i])), (uint256, uint256));
            assertEq(x, px, "x");
            assertEq(y, py_, "y");
            assertEq(mulmod(y, y, c.p), addmod(mulmod(mulmod(x, x, c.p), x, c.p), c.b, c.p), "on curve");
        }
    }

    function test_scalarMulMatchesPython() public {
        uint256[8] memory s = sizes();
        for (uint256 i = 0; i < s.length; ++i) {
            (CurveMath.Curve memory c,) = curve(s[i]);
            uint256 k = uint256(keccak256(abi.encode("k", i))) % (c.n - 1) + 1;
            (uint256 x, uint256 y) = abi.decode(py("ffi-mul", vm.toString(s[i]), vm.toString(k)), (uint256, uint256));
            assertTrue(h.isDiscreteLog(c, k, x, y), "k*G");
            assertFalse(h.isDiscreteLog(c, k + 1, x, y), "(k+1)*G");
            uint256 big = c.n > type(uint256).max - k ? type(uint256).max : k + c.n;
            assertFalse(h.isDiscreteLog(c, big, x, y), "k >= n rejected");
            assertFalse(h.isDiscreteLog(c, 0, x, y), "k = 0 rejected");
        }
    }

    function test_edgeScalars() public {
        (CurveMath.Curve memory c,) = curve(256);
        assertTrue(h.isDiscreteLog(c, 1, c.gx, c.gy), "1*G");
        // (n-1)*G = -G
        assertTrue(h.isDiscreteLog(c, c.n - 1, c.gx, c.p - c.gy), "(n-1)*G");
        (uint256 x, uint256 y) = abi.decode(py("ffi-mul", "256", "2"), (uint256, uint256));
        assertTrue(h.isDiscreteLog(c, 2, x, y), "2*G");
    }

    function test_gasOfLargestCheck() public {
        (CurveMath.Curve memory c,) = curve(256);
        uint256 k = c.n - 12345;
        (uint256 x, uint256 y) = abi.decode(py("ffi-mul", "256", vm.toString(k)), (uint256, uint256));
        uint256 g = gasleft();
        assertTrue(h.isDiscreteLog(c, k, x, y));
        g -= gasleft();
        emit log_named_uint("gas for a 256-bit check", g);
        assertLt(g, 500_000);
    }

    function test_expNegKnownValues() public view {
        assertEq(h.expNeg(0), 1e18);
        assertApproxEqRel(h.expNeg(1e18), 367879441171442321, 1e3); // e^-1
        assertApproxEqRel(h.expNeg(693147180559945309), 5e17, 1e3); // e^-ln2
        assertApproxEqRel(h.expNeg(10e18), 45399929762484, 1e6); // e^-10
        assertApproxEqRel(h.expNeg(0.115e18), 891366143906831360, 1e3); // ~ one week in the fast pool
        assertEq(h.expNeg(42e18), 0);
    }

    function testFuzz_expNegMultiplicative(uint64 a, uint64 b) public view {
        uint256 x = uint256(a) % 20e18;
        uint256 y = uint256(b) % 20e18;
        uint256 lhs = h.expNeg(x + y);
        uint256 rhs = h.expNeg(x) * h.expNeg(y) / 1e18;
        assertApproxEqAbs(lhs, rhs, 1e3);
        assertLe(h.expNeg(x + y), h.expNeg(x));
    }
}
