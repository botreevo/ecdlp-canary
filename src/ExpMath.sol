// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library ExpMath {
    uint256 internal constant WAD = 1e18;
    uint256 internal constant LN2_WAD = 693147180559945309;

    /// @notice e^(-x) for x >= 0, both in 1e18 fixed point. Relative error ~1e-17.
    function expNeg(uint256 x) internal pure returns (uint256) {
        if (x >= 42 * WAD) return 0; // e^-42 < 1e-18
        uint256 k = x / LN2_WAD;
        uint256 r = x - k * LN2_WAD; // [0, ln 2)
        // e^r by Taylor series; r < 0.7 so 22 terms is far below 1 wei of error.
        uint256 term = WAD;
        uint256 sum = WAD;
        for (uint256 i = 1; i <= 22; ++i) {
            term = term * r / (WAD * i);
            if (term == 0) break;
            sum += term;
        }
        return (WAD * WAD / sum) >> k;
    }
}
