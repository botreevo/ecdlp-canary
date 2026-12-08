// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Arithmetic on curves y^2 = x^3 + b over a prime p < 2^256 with p = 3 (mod 4).
/// All curves in the canary table have this shape (and prime order, so every point
/// other than infinity generates the group).
library CurveMath {
    struct Curve {
        uint256 bits;
        uint256 p;
        uint256 b;
        uint256 n; // group order (prime)
        uint256 gx;
        uint256 gy;
    }

    /// @notice Deterministic hash-to-curve by try-and-increment. Must match tools/canary.py.
    function hashToPoint(bytes32 seed, Curve memory c) internal view returns (uint256 x, uint256 y) {
        uint256 p = c.p;
        for (uint256 ctr = 0;; ++ctr) {
            uint256 h = uint256(keccak256(abi.encode(seed, c.bits, ctr)));
            x = h % p;
            uint256 rhs = addmod(mulmod(mulmod(x, x, p), x, p), c.b, p);
            if (rhs == 0) continue;
            y = modexp(rhs, (p + 1) / 4, p);
            if (mulmod(y, y, p) != rhs) continue;
            if ((y & 1) != (h >> 255)) y = p - y;
            return (x, y);
        }
    }

    /// @notice Whether k * G == (qx, qy). k must be in [1, n).
    function isDiscreteLog(Curve memory c, uint256 k, uint256 qx, uint256 qy) internal pure returns (bool) {
        if (k == 0 || k >= c.n) return false;
        (uint256 X, uint256 Y, uint256 Z) = mulG(c, k);
        if (Z == 0) return false;
        uint256 p = c.p;
        uint256 zz = mulmod(Z, Z, p);
        return X == mulmod(qx, zz, p) && Y == mulmod(qy, mulmod(zz, Z, p), p);
    }

    /// @dev Left-to-right double-and-add in Jacobian coordinates; Z == 0 means infinity.
    function mulG(Curve memory c, uint256 k) internal pure returns (uint256 X, uint256 Y, uint256 Z) {
        uint256 p = c.p;
        uint256 gx = c.gx;
        uint256 gy = c.gy;
        uint256 i = 255;
        while ((k >> i) & 1 == 0) --i; // k != 0
        (X, Y, Z) = (gx, gy, 1);
        while (i > 0) {
            --i;
            (X, Y, Z) = _double(X, Y, Z, p);
            if ((k >> i) & 1 == 1) (X, Y, Z) = _addAffine(X, Y, Z, gx, gy, p);
        }
    }

    /// @dev dbl-2009-l (a = 0).
    function _double(uint256 X, uint256 Y, uint256 Z, uint256 p) private pure returns (uint256, uint256, uint256) {
        if (Z == 0 || Y == 0) return (0, 1, 0);
        uint256 A = mulmod(X, X, p);
        uint256 B = mulmod(Y, Y, p);
        uint256 C = mulmod(B, B, p);
        uint256 t = addmod(X, B, p);
        // D = 2 * ((X + B)^2 - A - C)
        uint256 D = mulmod(2, addmod(mulmod(t, t, p), p - addmod(A, C, p), p), p);
        uint256 E = mulmod(3, A, p);
        uint256 F = mulmod(E, E, p);
        uint256 X3 = addmod(F, p - mulmod(2, D, p), p);
        uint256 Y3 = addmod(mulmod(E, addmod(D, p - X3, p), p), p - mulmod(8, C, p), p);
        uint256 Z3 = mulmod(mulmod(2, Y, p), Z, p);
        return (X3, Y3, Z3);
    }

    /// @dev madd-2007-bl: Jacobian + affine.
    function _addAffine(uint256 X1, uint256 Y1, uint256 Z1, uint256 x2, uint256 y2, uint256 p)
        private
        pure
        returns (uint256, uint256, uint256)
    {
        if (Z1 == 0) return (x2, y2, 1);
        uint256 Z1Z1 = mulmod(Z1, Z1, p);
        uint256 U2 = mulmod(x2, Z1Z1, p);
        uint256 S2 = mulmod(y2, mulmod(Z1, Z1Z1, p), p);
        uint256 H = addmod(U2, p - X1, p);
        uint256 r = mulmod(2, addmod(S2, p - Y1, p), p);
        if (H == 0) {
            if (r == 0) return _double(X1, Y1, Z1, p);
            return (0, 1, 0);
        }
        uint256 HH = mulmod(H, H, p);
        uint256 I = mulmod(4, HH, p);
        uint256 J = mulmod(H, I, p);
        uint256 V = mulmod(X1, I, p);
        uint256 X3 = addmod(addmod(mulmod(r, r, p), p - J, p), p - mulmod(2, V, p), p);
        uint256 Y3 = addmod(mulmod(r, addmod(V, p - X3, p), p), p - mulmod(2, mulmod(Y1, J, p), p), p);
        uint256 t = addmod(Z1, H, p);
        uint256 Z3 = addmod(mulmod(t, t, p), p - addmod(Z1Z1, HH, p), p);
        return (X3, Y3, Z3);
    }

    function modexp(uint256 base, uint256 e, uint256 m) internal view returns (uint256 r) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), 0x20)
            mstore(add(ptr, 0x40), 0x20)
            mstore(add(ptr, 0x60), base)
            mstore(add(ptr, 0x80), e)
            mstore(add(ptr, 0xa0), m)
            if iszero(staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)) { revert(0, 0) }
            r := mload(ptr)
        }
    }

    function leaf(Curve memory c) internal pure returns (bytes32) {
        return keccak256(abi.encode(c.bits, c.p, c.b, c.n, c.gx, c.gy));
    }

    /// @notice Sorted-pair Merkle proof (OpenZeppelin MerkleProof convention).
    function verifyProof(bytes32[] calldata proof, bytes32 root, bytes32 node) internal pure returns (bool) {
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 s = proof[i];
            node = node < s ? keccak256(abi.encode(node, s)) : keccak256(abi.encode(s, node));
        }
        return node == root;
    }
}
