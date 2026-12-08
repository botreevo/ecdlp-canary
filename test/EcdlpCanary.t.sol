// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "./Base.t.sol";
import {EcdlpCanary} from "../src/EcdlpCanary.sol";
import {CurveMath} from "../src/CurveMath.sol";
import {ExpMath} from "../src/ExpMath.sol";

contract Rejector {
    receive() external payable {
        revert("no thanks");
    }
}

contract EcdlpCanaryTest is Base {
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");

    uint8 FAST;
    uint8 SLOW;

    function setUp() public override {
        super.setUp();
        FAST = canary.FAST();
        SLOW = canary.SLOW();
    }

    function donate(address who, uint8 p, uint256 amount) internal {
        vm.deal(who, who.balance + amount);
        vm.prank(who);
        canary.donate{value: amount}(p);
    }

    // ------------------------------------------------------------------ pools

    function test_fastPoolReleasesToOneOverE() public {
        donate(alice, FAST, 0.5 ether);
        skip(61 days);
        (uint256 f, uint256 s) = canary.previewRelease();
        assertEq(s, 0);
        // 0.5 * (1 - 1/e) = 0.316 ETH, under the 1 ETH cap
        assertApproxEqRel(f, uint256(0.5 ether) * (1e18 - INV_E) / 1e18, 1e9);
    }

    function test_slowPoolReleasesToOneOverE() public {
        donate(alice, SLOW, 1 ether);
        skip(730 days);
        (, uint256 s) = canary.previewRelease();
        assertApproxEqRel(s, uint256(1 ether) * (1e18 - INV_E) / 1e18, 1e9);
    }

    function test_releaseIsPathIndependent() public {
        // Accruing often or rarely gives the same result (exponential decay composes).
        donate(alice, FAST, 0.9 ether);
        donate(bob, FAST, 0.9 ether); // second donation accrues; nothing has elapsed yet
        uint256 t0 = vm.getBlockTimestamp();
        for (uint256 i = 1; i <= 10; ++i) {
            vm.warp(t0 + i * 1 days);
            donate(carol, SLOW, 1 wei); // forces an accrual
        }
        (uint256 assets,,) = canary.pool(FAST);
        uint256 expected = 1.8 ether * expNeg(uint256(10 days) * 1e18 / 61 days) / 1e18;
        assertApproxEqRel(assets, expected, 1e10);
    }

    function test_budgetIsCappedAtMaxPrize() public {
        donate(alice, FAST, 100 ether);
        skip(30 days);
        vm.prank(alice);
        canary.withdraw(FAST, 0); // accrue
        assertEq(canary.budget(), 1 ether);
        (uint256 assets,,) = canary.pool(FAST);
        assertEq(assets, 99 ether, "only what fit under the cap left the pool");
    }

    function test_capSplitsProportionallyBetweenPools() public {
        donate(alice, FAST, 100 ether);
        donate(bob, SLOW, 100 ether);
        skip(30 days);
        (uint256 f, uint256 s) = canary.previewRelease();
        assertApproxEqAbs(f + s, 1 ether, 2);
        // fast releases ~12x as fast as slow, so it bears ~12x the cut
        assertApproxEqRel(f * 1e18 / s, _ratio(30 days), 1e15);
    }

    function _ratio(uint256 dt) internal pure returns (uint256) {
        uint256 rf = 1e18 - expNeg(dt * 1e18 / 61 days);
        uint256 rs = 1e18 - expNeg(dt * 1e18 / 730 days);
        return rf * 1e18 / rs;
    }

    function test_sharesAreProportionalAndWithdrawableAnyTime() public {
        donate(alice, SLOW, 3 ether);
        skip(100 days);
        donate(bob, SLOW, 1 ether); // joins at the decayed share price
        skip(100 days);
        vm.prank(alice);
        uint256 a = canary.withdraw(SLOW, type(uint256).max);
        // alice decays for 200 days, bob for 100 (the 1 ETH cap is never hit)
        assertApproxEqRel(a, 3 ether * expNeg(uint256(200 days) * 1e18 / 730 days) / 1e18, 1e12);
        assertEq(alice.balance, a);
        assertApproxEqRel(canary.balanceOf(SLOW, bob), 1 ether * expNeg(uint256(100 days) * 1e18 / 730 days) / 1e18, 1e12);
    }

    function test_partialWithdrawAndInsufficientShares() public {
        donate(alice, FAST, 1 ether);
        uint256 shares = canary.sharesOf(FAST, alice);
        vm.startPrank(alice);
        assertEq(canary.withdraw(FAST, shares / 4), 0.25 ether);
        vm.expectRevert(EcdlpCanary.InsufficientShares.selector);
        canary.withdraw(FAST, shares);
        vm.stopPrank();
    }

    function test_receiveDonatesToSlowPool() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(canary).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(canary.balanceOf(SLOW, alice), 1 ether);
    }

    function test_badPoolReverts() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        vm.expectRevert(EcdlpCanary.BadPool.selector);
        canary.donate{value: 1 ether}(2);
    }

    function test_drainedPoolStartsANewEpoch() public {
        donate(alice, FAST, 0.001 ether);
        skip(61 days * 40); // e^-40 of 1e15 wei is far below dust
        vm.prank(bob);
        canary.withdraw(FAST, 0); // accrue
        (uint256 assets,,) = canary.pool(FAST);
        assertLt(assets, canary.DUST());
        donate(bob, FAST, 1 ether);
        assertEq(canary.sharesOf(FAST, alice), 0, "old shares retired");
        assertApproxEqAbs(canary.balanceOf(FAST, bob), 1 ether + assets, 1);
    }

    // ------------------------------------------------------------------ rounds

    function test_noRoundUntilBudgetReachesMinPrize() public {
        donate(alice, SLOW, 1 ether); // releases ~0.0096 ETH/week: just under 0.01
        skip(6 days);
        vm.prank(keeper);
        vm.expectRevert(EcdlpCanary.NothingToDo.selector);
        canary.poke();
        skip(2 days);
        (, bool startDue,) = canary.pendingWork();
        assertTrue(startDue);
        vm.prank(keeper);
        canary.poke();
        assertEq(canary.roundCount(), 1);
        assertEq(canary.getRound(0).prize, 0.01 ether);
    }

    function test_smallFastTreasuryStillPaysEveryFewDays() public {
        // 1 ETH in the fast pool releases 0.01 ETH in ~0.6 days.
        donate(alice, FAST, 1 ether);
        skip(15 hours);
        vm.prank(keeper);
        canary.poke();
        assertEq(canary.roundCount(), 1);
    }

    function test_fullRoundLifecycle() public {
        uint256 round = startFundedRound(50 ether); // slow pool, capped at 1 ETH a round
        EcdlpCanary.Round memory r = canary.getRound(round);
        uint256 released = 50 ether - 50 ether * expNeg(uint256(7 days) * 1e18 / 730 days) / 1e18;
        assertApproxEqAbs(r.prize, released - MAX_TIP, 2, "prize = a week of release, less the capped start tip");
        assertEq(r.seed, keccak256(abi.encode(uint256(0xC0FFEE), round, address(canary))));

        // Alice solves 36 bits, Bob 34 bits. Both advertise their size publicly.
        uint256 kA = solve(r.seed, 36);
        uint256 kB = solve(r.seed, 34);
        uint256 iA = commitAs(alice, round, 36, kA, carol, "a");
        uint256 iB = commitAs(bob, round, 34, kB, bob, "b");
        assertEq(canary.getCommitment(round, iA).bits, 36);

        vm.warp(r.commitEnd);
        vm.expectRevert(EcdlpCanary.CommitPhaseOver.selector);
        canary.commit{value: r.stake}(round, 40, bytes32(0));

        revealAs(keeper, round, iB, kB, bob, "b");
        revealAs(keeper, round, iA, kA, carol, "a"); // a relayer can reveal for her
        assertEq(alice.balance, r.stake, "stake back to the committer");
        assertEq(bob.balance, r.stake);

        vm.warp(r.revealEnd);
        uint256 budgetBefore = canary.budget();
        vm.prank(carol); // the winner pokes: the finalize tip would have come out of her prize anyway
        uint256 tip = canary.poke();
        r = canary.getRound(round);
        assertTrue(r.finalized);
        assertEq(r.bestBits, 36);
        assertEq(r.bestRecipient, carol);
        assertEq(carol.balance, r.prize + tip, "carol gets the whole prize, plus the next round's start tip");
        assertEq(canary.roundCount(), 2, "the next round started in the same poke");
        budgetBefore;
    }

    function test_tieGoesToEarliestCommitment() public {
        uint256 round = startFundedRound(50 ether);
        bytes32 seed = seedOf(round);
        uint256 k = solve(seed, 33);
        uint256 i0 = commitAs(alice, round, 33, k, alice, "x");
        // Bob copies the answer after seeing it (say, in an early reveal) and commits later.
        uint256 i1 = commitAs(bob, round, 33, k, bob, "y");
        revealAs(bob, round, i1, k, bob, "y");
        assertEq(canary.getRound(round).bestRecipient, bob);
        revealAs(alice, round, i0, k, alice, "x");
        assertEq(canary.getRound(round).bestRecipient, alice, "earlier commitment wins");
    }

    function test_falseAdvertisingIsSlashed() public {
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Round memory r = canary.getRound(round);
        // Mallory claims 200 bits to scare people off, but has nothing.
        address mallory = makeAddr("mallory");
        uint256 i = commitAs(mallory, round, 200, 12345, mallory, "lie");
        (CurveMath.Curve memory c, bytes32[] memory proof) = curve(200);
        vm.expectRevert(EcdlpCanary.WrongSolution.selector);
        canary.reveal(round, i, 12345, mallory, "lie", c, proof);

        uint256 k = solve(r.seed, 32);
        commitAs(alice, round, 32, k, alice, "ok");
        revealAs(alice, round, 1, k, alice, "ok");

        vm.warp(r.revealEnd);
        (uint256 f, uint256 s) = canary.previewRelease();
        uint256 budgetBefore = canary.budget() + f + s;
        vm.prank(alice);
        uint256 tip = canary.poke();
        assertEq(canary.getRound(round).bestBits, 32);
        assertEq(mallory.balance, 0);
        // the slashed stake went to the budget, which then funded the next round and its tip
        EcdlpCanary.Round memory next = canary.getRound(round + 1);
        assertEq(canary.budget() + next.prize + tip, budgetBefore + r.stake);
    }

    function test_revealChecks() public {
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Round memory r = canary.getRound(round);
        uint256 k = solve(r.seed, 34);
        uint256 i = commitAs(alice, round, 34, k, alice, "s");
        (CurveMath.Curve memory c34, bytes32[] memory p34) = curve(34);
        (CurveMath.Curve memory c35, bytes32[] memory p35) = curve(35);

        vm.expectRevert(EcdlpCanary.BadCommitment.selector);
        canary.reveal(round, i, k, bob, "s", c34, p34); // recipient is bound

        vm.expectRevert(EcdlpCanary.BadCurve.selector);
        canary.reveal(round, i, k, alice, "s", c35, p35); // must be the advertised size

        c34.b += 1;
        vm.expectRevert(EcdlpCanary.BadCurve.selector);
        canary.reveal(round, i, k, alice, "s", c34, p34); // must be in the table
        c34.b -= 1;

        canary.reveal(round, i, k, alice, "s", c34, p34);
        vm.expectRevert(EcdlpCanary.AlreadyRevealed.selector);
        canary.reveal(round, i, k, alice, "s", c34, p34);
    }

    function test_revealAfterWindowFails() public {
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Round memory r = canary.getRound(round);
        uint256 k = solve(r.seed, 32);
        uint256 i = commitAs(alice, round, 32, k, alice, "s");
        vm.warp(r.revealEnd);
        (CurveMath.Curve memory c, bytes32[] memory proof) = curve(32);
        vm.expectRevert(EcdlpCanary.RevealPhaseOver.selector);
        canary.reveal(round, i, k, alice, "s", c, proof);
    }

    function test_commitChecks() public {
        uint256 round = startFundedRound(50 ether);
        vm.deal(alice, 1 ether);
        vm.startPrank(alice);
        vm.expectRevert(EcdlpCanary.BadStake.selector);
        canary.commit{value: 0.01 ether}(round, 40, bytes32(0));
        vm.expectRevert(EcdlpCanary.BadBits.selector);
        canary.commit{value: 0.05 ether}(round, 31, bytes32(0));
        vm.expectRevert(EcdlpCanary.BadBits.selector);
        canary.commit{value: 0.05 ether}(round, 257, bytes32(0));
        vm.expectRevert(EcdlpCanary.NoSuchRound.selector);
        canary.commit{value: 0.05 ether}(round + 1, 40, bytes32(0));
        vm.stopPrank();
    }

    function test_unclaimedPrizeReturnsToBudget() public {
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Round memory r = canary.getRound(round);
        vm.warp(r.revealEnd);
        vm.prank(keeper);
        canary.poke();
        EcdlpCanary.Round memory next = canary.getRound(round + 1);
        assertEq(canary.getRound(round).bestBits, 0);
        assertEq(next.prize, 1 ether, "the next round is full again");
        assertEq(keeper.balance, 2 * MAX_TIP, "two capped start tips; finalizing at once pays 0");
    }

    function test_roundsRunBackToBackWithOverlappingReveals() public {
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Round memory r = canary.getRound(round);
        vm.warp(r.commitEnd); // round 0 commit phase over; its reveal window is open
        vm.prank(keeper);
        canary.poke();
        assertEq(canary.roundCount(), 2);
        assertFalse(canary.getRound(round).finalized);
        // a solver can still reveal for round 0 while committing to round 1
        uint256 k = solve(r.seed, 32);
        vm.warp(r.commitEnd - 1);
        uint256 i = commitAs(alice, round, 32, k, alice, "s");
        vm.warp(r.commitEnd + 1 days);
        revealAs(alice, round, i, k, alice, "s");
        vm.warp(r.revealEnd);
        vm.prank(keeper);
        canary.poke();
        assertTrue(canary.getRound(round).finalized);
        assertEq(canary.roundCount(), 2, "round 1 is still open, so no new round");
    }

    // ------------------------------------------------------------------ keeper tips

    function test_tipRampsFromZeroAndCaps() public {
        uint256 round = startFundedRound(50 ether);
        assertEq(keeper.balance, MAX_TIP);
        EcdlpCanary.Round memory r = canary.getRound(round);

        // At the moment the reveal window closes, finalizing pays nothing yet.
        vm.warp(r.revealEnd);
        (bool fin,, uint256 tip) = canary.pendingWork();
        assertTrue(fin);
        // the start of the next round has been due since commitEnd: 2 days, so capped
        assertEq(tip, 0.005 ether);

        vm.warp(r.revealEnd + 30 minutes);
        (,, tip) = canary.pendingWork();
        assertEq(tip, 30 minutes * defaultParams().tipRate + 0.005 ether);

        uint256 before = keeper.balance;
        vm.prank(keeper);
        uint256 paid = canary.poke();
        assertEq(paid, tip);
        assertEq(keeper.balance - before, tip);
    }

    function test_startTipRampsFromLastLowObservation() public {
        skip(10 days); // long after deployment
        donate(alice, SLOW, 100 ether); // accrues: budget seen at 0
        skip(3 hours); // budget ~0.017 ETH
        (, bool startDue, uint256 tip) = canary.pendingWork();
        assertTrue(startDue);
        // ramp counts from the donation (3h * 0.001 ETH/h), not from deployment (capped)
        assertApproxEqAbs(tip, 0.003 ether, 1e12);
    }

    function test_startTipNeverEatsTheMinimumPrize() public {
        donate(alice, SLOW, 1 ether);
        skip(7.34 days); // budget just over 0.01 ETH
        vm.prank(keeper);
        uint256 tip = canary.poke();
        assertEq(canary.getRound(0).prize, 0.01 ether);
        assertLt(tip, 0.0001 ether);
    }

    // ------------------------------------------------------------------ admin & shutdown

    function test_onlyAdminAndBounds() public {
        EcdlpCanary.Params memory p = defaultParams();
        vm.expectRevert(EcdlpCanary.NotAdmin.selector);
        canary.setParams(p);

        vm.startPrank(admin);
        p.maxPrize = 11 ether;
        vm.expectRevert(EcdlpCanary.BadParams.selector);
        canary.setParams(p);
        p = defaultParams();
        p.minPrize = 2 ether; // > maxPrize and > bound
        vm.expectRevert(EcdlpCanary.BadParams.selector);
        canary.setParams(p);
        p = defaultParams();
        p.minBits = 31;
        vm.expectRevert(EcdlpCanary.BadParams.selector);
        canary.setParams(p);
        p = defaultParams();
        p.roundDuration = 12 hours;
        vm.expectRevert(EcdlpCanary.BadParams.selector);
        canary.setParams(p);
        p = defaultParams();
        p.maxTip = 1 ether;
        vm.expectRevert(EcdlpCanary.BadParams.selector);
        canary.setParams(p);

        p = defaultParams();
        p.minBits = 80;
        p.stake = 0.1 ether;
        canary.setParams(p);
        vm.stopPrank();
        (,, uint128 stake, uint16 minBits,,,,) = canary.params();
        assertEq(minBits, 80);
        assertEq(stake, 0.1 ether);
    }

    function test_paramChangesApplyToTheNextRound() public {
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Params memory p = defaultParams();
        p.minBits = 100;
        vm.prank(admin);
        canary.setParams(p);
        // this round keeps its snapshot
        uint256 k = solve(seedOf(round), 32);
        commitAs(alice, round, 32, k, alice, "s");
    }

    function test_adminTransferIsTwoStep() public {
        vm.prank(admin);
        canary.proposeAdmin(bob);
        assertEq(canary.admin(), admin);
        vm.prank(carol);
        vm.expectRevert(EcdlpCanary.NotAdmin.selector);
        canary.acceptAdmin();
        vm.prank(bob);
        canary.acceptAdmin();
        assertEq(canary.admin(), bob);
    }

    function test_shutdownReturnsEverythingToDonors() public {
        donate(bob, FAST, 2 ether);
        uint256 round = startFundedRound(50 ether); // donor (slow) 50 ETH
        EcdlpCanary.Round memory r = canary.getRound(round);
        uint256 k = solve(r.seed, 32);
        uint256 i = commitAs(alice, round, 32, k, alice, "s");
        commitAs(carol, round, 99, 1, carol, "lie"); // will be slashed

        skip(1 days);
        vm.prank(admin);
        canary.shutdown();
        assertEq(canary.budget(), 0);

        vm.deal(alice, alice.balance + 1 ether);
        vm.prank(alice);
        vm.expectRevert(EcdlpCanary.IsShutdown.selector);
        canary.donate{value: 1 ether}(FAST);

        // the running round still completes and pays out
        revealAs(alice, round, i, k, alice, "s");
        vm.warp(r.revealEnd);
        vm.prank(alice);
        canary.poke();
        assertEq(canary.roundCount(), 1, "no new rounds after shutdown");
        assertEq(alice.balance, 1 ether + r.stake + r.prize);

        // everything left is with the donors: pools hold the whole contract balance
        (uint256 fa,,) = canary.pool(FAST);
        (uint256 sa,,) = canary.pool(SLOW);
        assertEq(fa + sa, address(canary).balance);

        // a keeper pushes the refunds, for a tip capped at 10%
        skip(365 days);
        uint256 bobValue = canary.balanceOf(FAST, bob);
        vm.prank(keeper);
        uint256 tip = canary.refund(FAST, bob);
        assertEq(tip, MAX_TIP);
        assertEq(bob.balance, bobValue - tip);
        address donor = makeAddr("donor");
        vm.prank(donor);
        canary.withdraw(SLOW, type(uint256).max);
        assertLe(address(canary).balance, 2, "only rounding dust remains");
    }

    function test_refundRequiresShutdown() public {
        donate(bob, FAST, 1 ether);
        vm.expectRevert(EcdlpCanary.NotShutdown.selector);
        canary.refund(FAST, bob);
    }

    function test_rejectingRecipientDoesNotBlockFinalization() public {
        Rejector rej = new Rejector();
        uint256 round = startFundedRound(50 ether);
        EcdlpCanary.Round memory r = canary.getRound(round);
        uint256 k = solve(r.seed, 32);
        uint256 i = commitAs(alice, round, 32, k, address(rej), "s");
        revealAs(alice, round, i, k, address(rej), "s");
        vm.warp(r.revealEnd);
        vm.prank(keeper);
        canary.poke();
        assertEq(canary.owed(address(rej)), r.prize);
    }

    // ------------------------------------------------------------------ helpers

    uint256 constant MAX_TIP = 0.005 ether;
    uint256 constant INV_E = 367879441171442321;

    function expNeg(uint256 x) internal pure returns (uint256) {
        return ExpMath.expNeg(x);
    }
}
