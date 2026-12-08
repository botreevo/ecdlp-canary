// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EcdlpCanary} from "../src/EcdlpCanary.sol";
import {CurveMath} from "../src/CurveMath.sol";

/// Shared helpers. Curve data, challenge points and (small) solutions come from the Python
/// reference implementation via ffi, so the tests also check that the two agree.
abstract contract Base is Test {
    EcdlpCanary canary;
    address admin = makeAddr("admin");
    address keeper = makeAddr("keeper");
    bytes32 root;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        root = vm.parseJsonBytes32(vm.readFile("curves/curves.json"), ".merkleRoot");
        canary = new EcdlpCanary(admin, root, defaultParams());
    }

    function defaultParams() internal pure returns (EcdlpCanary.Params memory) {
        return EcdlpCanary.Params({
            minPrize: 0.01 ether,
            maxPrize: 1 ether,
            stake: 0.05 ether,
            minBits: 32,
            roundDuration: 7 days,
            revealWindow: 2 days,
            tipRate: uint64(0.001 ether) / 1 hours,
            maxTip: 0.005 ether
        });
    }

    function py(string memory cmd, string memory a, string memory b) internal returns (bytes memory) {
        string[] memory args = new string[](5);
        args[0] = "python3";
        args[1] = "tools/canary.py";
        args[2] = cmd;
        args[3] = a;
        args[4] = b;
        return vm.ffi(args);
    }

    function curve(uint256 bits) internal returns (CurveMath.Curve memory c, bytes32[] memory proof) {
        string[] memory args = new string[](4);
        args[0] = "python3";
        args[1] = "tools/canary.py";
        args[2] = "ffi-curve";
        args[3] = vm.toString(bits);
        bytes memory out = vm.ffi(args);
        (c, proof) = abi.decode(out, (CurveMath.Curve, bytes32[]));
    }

    function solve(bytes32 seed, uint256 bits) internal returns (uint256) {
        return abi.decode(py("ffi-solve", vm.toString(seed), vm.toString(bits)), (uint256));
    }

    function seedOf(uint256 round) internal view returns (bytes32) {
        return canary.getRound(round).seed;
    }

    function hashOf(uint256 round, uint256 bits, uint256 k, address recipient, bytes32 salt)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(round, bits, k, recipient, salt));
    }

    /// Fund the slow pool and let enough accrue that a round can start, then start it.
    function startFundedRound(uint256 donation) internal returns (uint256 round) {
        address donor = makeAddr("donor");
        vm.deal(donor, donation);
        uint8 slow = canary.SLOW(); // (not inline: it would use up the prank)
        vm.prank(donor);
        canary.donate{value: donation}(slow);
        skip(7 days);
        vm.prevrandao(bytes32(uint256(0xC0FFEE)));
        vm.prank(keeper);
        canary.poke();
        round = canary.roundCount() - 1;
    }

    /// Commit a solution for `bits` from `solver`, paying the stake.
    function commitAs(address solver, uint256 round, uint256 bits, uint256 k, address recipient, bytes32 salt)
        internal
        returns (uint256 index)
    {
        uint256 stake = canary.getRound(round).stake;
        vm.deal(solver, solver.balance + stake);
        vm.prank(solver);
        index = canary.commit{value: stake}(round, bits, hashOf(round, bits, k, recipient, salt));
    }

    function revealAs(address sender, uint256 round, uint256 index, uint256 k, address recipient, bytes32 salt)
        internal
    {
        uint256 bits = canary.getCommitment(round, index).bits;
        (CurveMath.Curve memory c, bytes32[] memory proof) = curve(bits);
        vm.prank(sender);
        canary.reveal(round, index, k, recipient, salt, c, proof);
    }
}
