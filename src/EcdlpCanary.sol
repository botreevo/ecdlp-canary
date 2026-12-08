// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CurveMath} from "./CurveMath.sol";
import {ExpMath} from "./ExpMath.sol";

/// @title ECDLP Canary
/// @notice A standing, autonomous bounty for elliptic-curve discrete logs on curves shaped
/// like secp256k1, at every size from `minBits` to 256. Each round takes a seed from the
/// beacon chain's RANDAO, which fixes a challenge point on every curve in the table. Solvers
/// commit to a solution and publicly advertise its size, then reveal. The largest size
/// revealed wins the round's prize. The winning sizes over time measure what a given amount
/// of money buys against the elliptic-curve discrete log problem.
///
/// Donations go to one of two pools that release into the prize budget at an exponential
/// rate: FAST (1/e remaining after ~2 months) or SLOW (1/e after ~2 years). Donors hold
/// shares and can withdraw what is left of theirs at any time.
///
/// The contract keeps itself running: any work that is due (starting a round, finalizing
/// one, refunding donors after shutdown) can be done by anyone through poke()/refund(),
/// with a tip that rises linearly from zero the longer the work has been due.
///
/// The admin (a multisig) can only tune parameters within hard bounds and shut the contract
/// down, which returns the budget to the pools for donors to withdraw. It cannot take funds.
contract EcdlpCanary {
    using CurveMath for CurveMath.Curve;

    // ------------------------------------------------------------------ constants

    uint8 public constant FAST = 0;
    uint8 public constant SLOW = 1;
    uint256 public constant FAST_TIME_CONSTANT = 61 days; // ~2 months to 1/e
    uint256 public constant SLOW_TIME_CONSTANT = 730 days; // ~2 years to 1/e

    uint256 public constant TABLE_MIN_BITS = 32;
    uint256 public constant TABLE_MAX_BITS = 256;

    /// @dev A pool whose assets fall below this is treated as empty when the next donation
    /// arrives: old shares are retired (they were worth less than this in total).
    uint256 public constant DUST = 1 gwei;

    // Hard bounds on what the admin can set.
    uint256 public constant MIN_PRIZE_LO = 0.001 ether;
    uint256 public constant MIN_PRIZE_HI = 1 ether;
    uint256 public constant MAX_PRIZE_LO = 0.01 ether;
    uint256 public constant MAX_PRIZE_HI = 10 ether;
    uint256 public constant STAKE_LO = 0.001 ether;
    uint256 public constant STAKE_HI = 1 ether;
    uint256 public constant ROUND_LO = 1 days;
    uint256 public constant ROUND_HI = 30 days;
    uint256 public constant REVEAL_LO = 1 days;
    uint256 public constant REVEAL_HI = 7 days;
    uint256 public constant TIP_RATE_HI = 0.01 ether / uint256(1 hours);
    uint256 public constant MAX_TIP_HI = 0.05 ether;
    uint256 public constant REFUND_TIP_DIVISOR = 10; // a refund tip never exceeds 10% of the refund

    // ------------------------------------------------------------------ types

    struct Params {
        uint128 minPrize; // a round starts only when the budget can pay at least this
        uint128 maxPrize; // a round never pays more than this; the budget never accrues past it
        uint128 stake; // bond per commitment, slashed if it isn't revealed as valid
        uint16 minBits; // smallest curve accepted
        uint32 roundDuration; // commit phase length
        uint32 revealWindow; // time after the commit phase to reveal
        uint64 tipRate; // keeper tip growth, wei per second overdue
        uint128 maxTip; // keeper tip cap
    }

    struct Round {
        bytes32 seed;
        uint64 start;
        uint64 commitEnd;
        uint64 revealEnd;
        uint16 minBits;
        uint16 bestBits; // 0 until a valid reveal
        uint32 bestIndex; // commitment index + 1, 0 if none
        bool finalized;
        uint128 prize;
        uint128 stake;
        uint128 stakeHeld; // stakes of commitments not yet revealed
        address bestRecipient;
    }

    struct Commitment {
        address committer;
        uint16 bits;
        bool revealed;
        uint64 time;
        bytes32 hash;
    }

    struct Holding {
        uint64 epoch;
        uint256 shares;
    }

    struct Pool {
        uint256 assets;
        uint256 totalShares;
        uint64 epoch;
        mapping(address => Holding) holdings;
    }

    // ------------------------------------------------------------------ state

    bytes32 public immutable curveRoot;
    uint64 public immutable deployedAt;

    address public admin;
    address public pendingAdmin;
    Params public params;

    Pool[2] internal _pools;
    uint256 public budget; // released from the pools, waiting to become prizes and tips
    uint64 public lastAccrual;
    uint64 public budgetLowSince; // last time the budget was seen below minPrize
    uint64 public shutdownAt;

    Round[] internal _rounds;
    mapping(uint256 => Commitment[]) internal _commitments;
    uint256 public nextToFinalize;

    mapping(address => uint256) public owed; // payments whose push failed; pull with claimOwed()

    uint256 private _lock = 1;

    // ------------------------------------------------------------------ events

    event Donated(uint8 indexed pool, address indexed donor, uint256 amount, uint256 shares);
    event Withdrawn(uint8 indexed pool, address indexed donor, uint256 amount, uint256 shares);
    event Released(uint256 fromFast, uint256 fromSlow, uint256 budget);
    event RoundStarted(
        uint256 indexed round,
        bytes32 seed,
        uint256 prize,
        uint256 minBits,
        uint256 stake,
        uint256 commitEnd,
        uint256 revealEnd
    );
    event Committed(uint256 indexed round, uint256 indexed index, address indexed committer, uint256 bits);
    event Revealed(uint256 indexed round, uint256 indexed index, uint256 bits, uint256 k, address recipient);
    event RoundFinalized(
        uint256 indexed round, uint256 bits, address winner, uint256 prizePaid, uint256 slashed, uint256 prize
    );
    event Tipped(address indexed keeper, uint256 amount);
    event ParamsChanged(Params params);
    event AdminProposed(address admin);
    event AdminChanged(address admin);
    event Shutdown(uint256 returnedToPools);
    event PaymentDeferred(address indexed to, uint256 amount);

    // ------------------------------------------------------------------ errors

    error BadPool();
    error BadParams();
    error NotAdmin();
    error IsShutdown();
    error NotShutdown();
    error NothingToDo();
    error ZeroAmount();
    error InsufficientShares();
    error NoSuchRound();
    error CommitPhaseOver();
    error RevealPhaseOver();
    error BadBits();
    error BadStake();
    error AlreadyRevealed();
    error BadCommitment();
    error BadCurve();
    error WrongSolution();
    error TransferFailed();
    error Reentrant();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrant();
        _lock = 2;
        _;
        _lock = 1;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor(address admin_, bytes32 curveRoot_, Params memory params_) {
        _checkParams(params_);
        admin = admin_;
        curveRoot = curveRoot_;
        params = params_;
        deployedAt = uint64(block.timestamp);
        lastAccrual = uint64(block.timestamp);
        budgetLowSince = uint64(block.timestamp);
        emit AdminChanged(admin_);
        emit ParamsChanged(params_);
    }

    // ------------------------------------------------------------------ donors

    receive() external payable {
        _donate(SLOW, msg.sender, msg.value);
    }

    /// @notice Donate to a pool. FAST spends ~63% of what's left every 2 months (1/e remains), SLOW every 2 years.
    function donate(uint8 poolId) external payable returns (uint256 shares) {
        return _donate(poolId, msg.sender, msg.value);
    }

    /// @notice Donate on behalf of someone else (they own the shares).
    function donateFor(uint8 poolId, address donor) external payable returns (uint256 shares) {
        return _donate(poolId, donor, msg.value);
    }

    /// @notice Withdraw what is left of your donation. Pass type(uint256).max for everything.
    function withdraw(uint8 poolId, uint256 shares) external nonReentrant returns (uint256 amount) {
        _accrue();
        amount = _burn(poolId, msg.sender, shares);
        _send(msg.sender, amount);
    }

    /// @notice After shutdown, anyone can push a donor's remaining balance to them, for a tip
    /// taken from it (rising from zero after shutdown, never more than 10% of the refund).
    function refund(uint8 poolId, address donor) external nonReentrant returns (uint256 tip) {
        if (shutdownAt == 0) revert NotShutdown();
        uint256 amount = _burn(poolId, donor, type(uint256).max);
        if (amount == 0) revert NothingToDo();
        tip = _rampTip(shutdownAt);
        if (tip > amount / REFUND_TIP_DIVISOR) tip = amount / REFUND_TIP_DIVISOR;
        _send(donor, amount - tip);
        if (tip > 0) {
            emit Tipped(msg.sender, tip);
            _send(msg.sender, tip);
        }
    }

    // ------------------------------------------------------------------ solvers

    /// @notice Commit to a solution for `bits`, publicly. The stake comes back on a valid reveal.
    /// @param hash keccak256(abi.encode(round, bits, k, recipient, salt))
    function commit(uint256 round, uint256 bits, bytes32 hash) external payable returns (uint256 index) {
        if (round >= _rounds.length) revert NoSuchRound();
        Round storage r = _rounds[round];
        if (block.timestamp >= r.commitEnd) revert CommitPhaseOver();
        if (bits < r.minBits || bits > TABLE_MAX_BITS) revert BadBits();
        if (msg.value != r.stake) revert BadStake();
        r.stakeHeld += uint128(msg.value);
        index = _commitments[round].length;
        _commitments[round].push(
            Commitment({
                committer: msg.sender, bits: uint16(bits), revealed: false, time: uint64(block.timestamp), hash: hash
            })
        );
        emit Committed(round, index, msg.sender, bits);
    }

    /// @notice Reveal a committed solution. Anyone may submit it (e.g. a relayer). The prize
    /// goes to `recipient`, the stake back to the committer.
    function reveal(
        uint256 round,
        uint256 index,
        uint256 k,
        address recipient,
        bytes32 salt,
        CurveMath.Curve calldata curve,
        bytes32[] calldata proof
    ) external nonReentrant {
        if (round >= _rounds.length) revert NoSuchRound();
        Round storage r = _rounds[round];
        if (block.timestamp >= r.revealEnd) revert RevealPhaseOver();
        Commitment storage cm = _commitments[round][index];
        if (cm.revealed) revert AlreadyRevealed();
        if (keccak256(abi.encode(round, uint256(cm.bits), k, recipient, salt)) != cm.hash) revert BadCommitment();

        CurveMath.Curve memory c = curve;
        if (c.bits != cm.bits || !CurveMath.verifyProof(proof, curveRoot, c.leaf())) revert BadCurve();
        (uint256 qx, uint256 qy) = CurveMath.hashToPoint(r.seed, c);
        if (!c.isDiscreteLog(k, qx, qy)) revert WrongSolution();

        cm.revealed = true;
        r.stakeHeld -= r.stake;
        if (cm.bits > r.bestBits || (cm.bits == r.bestBits && index + 1 < r.bestIndex)) {
            r.bestBits = cm.bits;
            r.bestIndex = uint32(index + 1);
            r.bestRecipient = recipient;
        }
        emit Revealed(round, index, cm.bits, k, recipient);
        _send(cm.committer, r.stake);
    }

    // ------------------------------------------------------------------ keepers

    /// @notice Do whatever is due: finalize rounds whose reveal window has closed, and start a
    /// new round if none is open and the budget allows. Pays a tip that rises from zero the
    /// longer the work has been due. Reverts if there is nothing to do.
    function poke() external nonReentrant returns (uint256 tip) {
        _accrue();
        bool did;
        for (uint256 i = 0; i < 8 && nextToFinalize < _rounds.length; ++i) {
            Round storage r = _rounds[nextToFinalize];
            if (block.timestamp < r.revealEnd) break;
            tip += _finalize(nextToFinalize++);
            did = true;
        }
        (bool canStart, uint256 dueSince) = _startable();
        if (canStart) {
            // The tip never eats into the minimum prize, so a round can always start once
            // the budget reaches it; keepers simply wait until the tip is worth their gas.
            uint256 t = _rampTip(dueSince);
            if (t > budget - params.minPrize) t = budget - params.minPrize;
            budget -= t;
            tip += t;
            _startRound();
            did = true;
        }
        if (!did) revert NothingToDo();
        if (tip > 0) {
            emit Tipped(msg.sender, tip);
            _send(msg.sender, tip);
        }
    }

    /// @notice Collect a payment that couldn't be pushed (e.g. a recipient contract that reverted).
    function claimOwed() external nonReentrant {
        uint256 amount = owed[msg.sender];
        if (amount == 0) revert NothingToDo();
        owed[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------------ admin

    function setParams(Params calldata p) external onlyAdmin {
        _checkParams(p);
        _accrue(); // accrue under the old cap first
        params = p;
        emit ParamsChanged(p);
    }

    /// @notice Stop starting rounds and return the budget to the pools. Rounds already running
    /// finish normally. Irreversible.
    function shutdown() external onlyAdmin {
        if (shutdownAt != 0) revert IsShutdown();
        _accrue();
        shutdownAt = uint64(block.timestamp);
        uint256 b = budget;
        budget = 0;
        _returnToPools(b);
        emit Shutdown(b);
    }

    function proposeAdmin(address a) external onlyAdmin {
        pendingAdmin = a;
        emit AdminProposed(a);
    }

    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotAdmin();
        admin = msg.sender;
        pendingAdmin = address(0);
        emit AdminChanged(msg.sender);
    }

    // ------------------------------------------------------------------ views

    function roundCount() external view returns (uint256) {
        return _rounds.length;
    }

    function getRound(uint256 round) external view returns (Round memory) {
        return _rounds[round];
    }

    function commitmentCount(uint256 round) external view returns (uint256) {
        return _commitments[round].length;
    }

    function getCommitment(uint256 round, uint256 index) external view returns (Commitment memory) {
        return _commitments[round][index];
    }

    function pool(uint8 p) external view returns (uint256 assets, uint256 totalShares, uint64 epoch) {
        Pool storage pl = _pool(p);
        return (pl.assets, pl.totalShares, pl.epoch);
    }

    function sharesOf(uint8 p, address donor) public view returns (uint256) {
        Pool storage pl = _pool(p);
        Holding storage h = pl.holdings[donor];
        return h.epoch == pl.epoch ? h.shares : 0;
    }

    /// @notice A donor's current balance in a pool, as of the last accrual.
    function balanceOf(uint8 p, address donor) external view returns (uint256) {
        Pool storage pl = _pool(p);
        uint256 s = sharesOf(p, donor);
        return s == 0 ? 0 : s * pl.assets / pl.totalShares;
    }

    /// @notice What accrual would release right now, without changing state.
    function previewRelease() public view returns (uint256 fromFast, uint256 fromSlow) {
        if (shutdownAt != 0) return (0, 0);
        uint256 dt = block.timestamp - lastAccrual;
        fromFast = _decay(_pools[FAST].assets, dt, FAST_TIME_CONSTANT);
        fromSlow = _decay(_pools[SLOW].assets, dt, SLOW_TIME_CONSTANT);
        uint256 room = params.maxPrize > budget ? params.maxPrize - budget : 0;
        uint256 total = fromFast + fromSlow;
        if (total > room) {
            fromFast = fromFast * room / total;
            fromSlow = fromSlow * room / total;
        }
    }

    /// @notice Whether poke() would do anything now, and roughly what it would pay.
    function pendingWork() external view returns (bool finalizeDue, bool startDue, uint256 tip) {
        if (nextToFinalize < _rounds.length) {
            Round storage r = _rounds[nextToFinalize];
            if (block.timestamp >= r.revealEnd) {
                finalizeDue = true;
                uint256 t = _rampTip(r.revealEnd);
                uint256 pot = uint256(r.prize) + r.stakeHeld;
                tip += t < pot ? t : pot;
            }
        }
        (uint256 f, uint256 s) = previewRelease();
        uint256 b = budget + f + s;
        if (shutdownAt == 0 && b >= params.minPrize && !_roundOpen()) {
            uint256 t = _rampTip(_startDueSince(budgetLowSince));
            if (t > b - params.minPrize) t = b - params.minPrize;
            startDue = true;
            tip += t;
        }
    }

    // ------------------------------------------------------------------ internals

    function _donate(uint8 p, address donor, uint256 amount) internal returns (uint256 shares) {
        if (shutdownAt != 0) revert IsShutdown();
        if (amount == 0) revert ZeroAmount();
        _accrue();
        Pool storage pl = _pool(p);
        if (pl.totalShares != 0 && pl.assets < DUST) {
            // Everything has been released; retire the old shares.
            pl.epoch++;
            pl.totalShares = 0;
        }
        shares = pl.totalShares == 0 ? amount : amount * pl.totalShares / pl.assets;
        if (shares == 0) revert ZeroAmount();
        Holding storage h = pl.holdings[donor];
        if (h.epoch != pl.epoch) {
            h.epoch = pl.epoch;
            h.shares = 0;
        }
        h.shares += shares;
        pl.totalShares += shares;
        pl.assets += amount;
        emit Donated(p, donor, amount, shares);
    }

    function _burn(uint8 p, address donor, uint256 shares) internal returns (uint256 amount) {
        Pool storage pl = _pool(p);
        uint256 have = sharesOf(p, donor);
        if (shares == type(uint256).max) shares = have;
        if (shares > have) revert InsufficientShares();
        if (shares == 0) return 0;
        amount = shares * pl.assets / pl.totalShares;
        pl.holdings[donor].shares = have - shares;
        pl.totalShares -= shares;
        pl.assets -= amount;
        emit Withdrawn(p, donor, amount, shares);
    }

    function _accrue() internal {
        if (block.timestamp == lastAccrual) return;
        (uint256 f, uint256 s) = previewRelease();
        lastAccrual = uint64(block.timestamp);
        if (f + s > 0) {
            _pools[FAST].assets -= f;
            _pools[SLOW].assets -= s;
            budget += f + s;
            emit Released(f, s, budget);
        }
        if (budget < params.minPrize) budgetLowSince = uint64(block.timestamp);
    }

    function _decay(uint256 assets, uint256 dt, uint256 tau) internal pure returns (uint256) {
        if (assets == 0 || dt == 0) return 0;
        return assets - assets * ExpMath.expNeg(dt * 1e18 / tau) / 1e18;
    }

    function _roundOpen() internal view returns (bool) {
        uint256 n = _rounds.length;
        return n > 0 && block.timestamp < _rounds[n - 1].commitEnd;
    }

    function _startDueSince(uint64 low) internal view returns (uint256 since) {
        uint256 n = _rounds.length;
        since = n > 0 ? _rounds[n - 1].commitEnd : deployedAt;
        if (low > since) since = low;
    }

    function _startable() internal view returns (bool, uint256) {
        if (shutdownAt != 0 || _roundOpen() || budget < params.minPrize) return (false, 0);
        return (true, _startDueSince(budgetLowSince));
    }

    function _startRound() internal {
        Params memory p = params;
        uint256 prize = budget < p.maxPrize ? budget : p.maxPrize;
        budget -= prize;
        uint256 id = _rounds.length;
        bytes32 seed = keccak256(abi.encode(block.prevrandao, id, address(this)));
        uint64 commitEnd = uint64(block.timestamp) + p.roundDuration;
        uint64 revealEnd = commitEnd + p.revealWindow;
        _rounds.push(
            Round({
                seed: seed,
                start: uint64(block.timestamp),
                commitEnd: commitEnd,
                revealEnd: revealEnd,
                minBits: p.minBits,
                bestBits: 0,
                bestIndex: 0,
                finalized: false,
                prize: uint128(prize),
                stake: p.stake,
                stakeHeld: 0,
                bestRecipient: address(0)
            })
        );
        if (budget < p.minPrize) budgetLowSince = uint64(block.timestamp);
        emit RoundStarted(id, seed, prize, p.minBits, p.stake, commitEnd, revealEnd);
    }

    /// @dev The finalization tip comes out of the round's own pot (slashed stakes first, then
    /// the prize), so it works after shutdown too. A winner can poke for free.
    function _finalize(uint256 id) internal returns (uint256 tip) {
        Round storage r = _rounds[id];
        r.finalized = true;
        uint256 slashed = r.stakeHeld;
        uint256 prize = r.prize;
        r.stakeHeld = 0;
        tip = _rampTip(r.revealEnd);
        if (tip > slashed + prize) tip = slashed + prize;
        if (tip <= slashed) {
            slashed -= tip;
        } else {
            prize -= tip - slashed;
            slashed = 0;
        }
        uint256 paid;
        if (r.bestIndex != 0) {
            paid = prize;
            _send(r.bestRecipient, prize);
        } else {
            _toBudget(prize);
        }
        _toBudget(slashed);
        emit RoundFinalized(id, r.bestBits, r.bestRecipient, paid, slashed, r.prize);
    }

    function _toBudget(uint256 amount) internal {
        if (amount == 0) return;
        if (shutdownAt != 0) _returnToPools(amount);
        else budget += amount;
    }

    function _returnToPools(uint256 amount) internal {
        if (amount == 0) return;
        uint256 a0 = _pools[FAST].assets;
        uint256 a1 = _pools[SLOW].assets;
        uint256 toFast = a0 + a1 == 0 ? 0 : amount * a0 / (a0 + a1);
        _pools[FAST].assets += toFast;
        _pools[SLOW].assets += amount - toFast;
    }

    function _rampTip(uint256 dueSince) internal view returns (uint256 t) {
        if (block.timestamp <= dueSince) return 0;
        t = (block.timestamp - dueSince) * params.tipRate;
        if (t > params.maxTip) t = params.maxTip;
    }

    /// @dev Push ETH; if the recipient rejects it, record it for claimOwed() so nothing blocks.
    function _send(address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok,) = to.call{value: amount, gas: 100_000}("");
        if (!ok) {
            owed[to] += amount;
            emit PaymentDeferred(to, amount);
        }
    }

    function _pool(uint8 p) internal view returns (Pool storage) {
        if (p > SLOW) revert BadPool();
        return _pools[p];
    }

    function _checkParams(Params memory p) internal pure {
        if (
            p.minPrize < MIN_PRIZE_LO || p.minPrize > MIN_PRIZE_HI || p.maxPrize < MAX_PRIZE_LO
                || p.maxPrize > MAX_PRIZE_HI || p.minPrize > p.maxPrize || p.stake < STAKE_LO || p.stake > STAKE_HI
                || p.minBits < TABLE_MIN_BITS || p.minBits > TABLE_MAX_BITS || p.roundDuration < ROUND_LO
                || p.roundDuration > ROUND_HI || p.revealWindow < REVEAL_LO || p.revealWindow > REVEAL_HI
                || p.tipRate > TIP_RATE_HI || p.maxTip > MAX_TIP_HI
        ) revert BadParams();
    }
}
