# ECDLP Canary

> **Not deployed.** This is one person's idea, shared early for discussion. It isn't an official
> project of any organisation, and no one has committed to fund or deploy it. No contract exists
> on any network, the code hasn't been audited, and there is nothing to donate to. The numbers on
> the preview site are simulated.

A standing, autonomous bounty that measures how big an elliptic-curve discrete log a given
amount of money can buy, every week.

Each round, the contract takes a seed from the beacon chain's RANDAO. The seed fixes a random
challenge point on each of 225 curves shaped like secp256k1, from 32 to 256 bits. Solvers commit
to a solution and publicly advertise its size, then reveal. The largest size revealed wins the
round's prize. Plotting the winning size over time (adjusted for prize size) gives a continuous
reading of the cost of breaking the curve. It should creep up slowly with cheaper hardware. A jump
means someone knows something.

The prize is capped on purpose. The goal is to make it easy for anyone holding a real improvement
to show it quietly and anonymously, not to fund research into breaks.


```
src/EcdlpCanary.sol     the contract
src/CurveMath.sol       hash-to-curve, scalar multiplication, Merkle proofs
src/ExpMath.sol         e^-x for the pool decay
curves/curves.json      the curve table and its Merkle root
tools/canary.py         reference implementation: generate/verify curves, challenge points, solve, commitments
test/                   Foundry tests (use ffi to cross-check against the Python tool)
site/index.html         static website (simulated data until CONFIG.address is set)
script/Deploy.s.sol     deployment
```

## Mechanism

### Curves

For each size n in 32..256: the curve y² = x³ + b over the largest prime p < 2ⁿ with
p ≡ 7 (mod 12), using the smallest b > 0 that gives a prime group order. That's secp256k1's
shape: j-invariant 0, prime order, and the same GLV endomorphism attackers can exploit, so results
carry over. p ≡ 3 (mod 4) makes square roots one modexp. p ≡ 1 (mod 3) keeps the curve ordinary
(p ≡ 2 mod 3 would make it supersingular and weak to MOV). Orders come from the CM method (six
sextic twists) and are confirmed by a point check. The generator is hashed to the curve from
`keccak256("ecdlp-canary generator v1")`, so nobody chose it.

The contract stores only the Merkle root. A reveal supplies the curve and its proof. Anyone can
regenerate and check the whole table: `python3 tools/canary.py verify-curves`.

Curves are fixed and only the point changes each round. Fixed curves allow precomputation, but
precomputation that makes each later solve cheap costs about 2^(2n/3), roughly 2⁷³ operations at
110 bits. That doesn't pay off against these prizes.

### Rounds

- **Open.** `poke()` opens a round when none is accepting commitments and the budget is at least
  `minPrize`. Prize = min(budget, `maxPrize`). Seed = `keccak256(prevrandao, roundId, address)`.
  Challenge point for size n = `hashToPoint(seed, n)` (try-and-increment). Nothing else is stored.
- **Commit** (`roundDuration`, default 7 days). `commit(round, bits, hash)` with the stake, where
  `hash = keccak256(abi.encode(round, bits, k, recipient, salt))`. The size is public; k is sealed.
- **Reveal** (until `revealWindow` after commitments close, default 2 days). Anyone can submit
  `reveal(...)`. The contract checks the hash, the curve's Merkle proof and k·G = Q, then returns
  the stake to the committer. The largest size wins; ties go to the earliest commitment.
- **Finalize.** `poke()` after the reveal window pays the winner's sealed recipient. Unrevealed
  stakes are slashed. An unclaimed prize and slashed stakes go back to the budget.
- Rounds run back to back: round r+1 can open while round r is still taking reveals.

Why it's safe to reveal: copying a revealed k and committing it yourself gets a later commitment
index, so it loses the tie. The recipient is inside the hash, so a relayer can't redirect the
prize. Advertising the size up front makes progress visible during the round. The stake makes
fake claims, such as "256 bits" posted to scare competitors off, cost money.

### Treasury

Two pools; donors choose:

| Pool | Time for what's left to fall to 1/e (about 37%) | `donate(0)` / `donate(1)` |
|---|---|---|
| FAST | 61 days | `donate(0)` |
| SLOW | 730 days | `donate(1)`, or plain ETH transfer |

Release is continuous: over dt, each pool releases `assets·(1 − e^(−dt/τ))` into the budget,
accrued lazily on every interaction. The budget never fills past `maxPrize`. When it's full,
release pauses and the cut is split proportionally between the pools, so a large treasury spends
slower than its nominal rate rather than raising prizes.

Donors hold per-pool shares (ERC-4626-style) and can `withdraw` what's left of theirs at any time.
If a pool ever decays below 1 gwei, the next donation retires the old shares (an epoch counter), so
share prices can't overflow over decades.

With the defaults, 1 ETH in the fast pool funds a 0.01 ETH round about every 15 hours of release.
The same 1 ETH in the slow pool takes about a week.

### Keepers

There's no operator. `poke()` does whatever is due and pays the caller a tip that rises linearly
from zero (`tipRate`, default 0.001 ETH/hour) up to `maxTip` (default 0.005 ETH):

- **Finalize** is due from `revealEnd`. Its tip comes out of the round's own pot (slashed stakes
  first, then the prize). The winner can poke at `revealEnd` and keep everything.
- **Open a round** is due from the later of the previous round's close and the last time the
  budget was seen below `minPrize`. Its tip comes from the budget and never cuts the prize below
  `minPrize`.
- **Refund after shutdown**: `refund(pool, donor)` pushes a donor's balance to them, for a tip of
  at most 10% of it.

`pendingWork()` tells keepers whether poking pays.

### Admin

A multisig, set at deployment (transferable in two steps). It can:

- `setParams` within hard bounds in the code:

  | Parameter | Default | Bounds |
  |---|---|---|
  | `minPrize` | 0.01 ETH | 0.001 – 1 ETH |
  | `maxPrize` | 1 ETH | 0.01 – 10 ETH |
  | `stake` | 0.05 ETH | 0.001 – 1 ETH |
  | `minBits` | 64 | 32 – 256 |
  | `roundDuration` | 7 days | 1 – 30 days |
  | `revealWindow` | 2 days | 1 – 7 days |
  | `tipRate` | 0.001 ETH/h | ≤ 0.01 ETH/h |
  | `maxTip` | 0.005 ETH | ≤ 0.05 ETH |

  Changes apply from the next round (each round snapshots its parameters).
- `shutdown()`, which is irreversible. No new rounds start, the budget goes back to the pools
  pro rata, and running rounds finish normally (their leftovers also go to the pools). Donors
  withdraw, or keepers push refunds.

The admin can't take funds, change the curves or the pool rates, or upgrade the contract. A v2
would be a new contract, with donors moving over by withdrawing.

## Gas

From the test suite (optimizer, via-IR):

| Call | Gas |
|---|---|
| `donate` | ~100k |
| `commit` | ~95k |
| `poke` (finalize + open) | ~180–235k |
| `reveal`, small curve | ~165k |
| `reveal`, 256-bit curve | ~165k + ~450k for the scalar multiplication |

At 1 gwei a reveal of a ~110-bit curve costs about 0.0003 ETH. At 10 gwei a 256-bit reveal would
cost about 0.006 ETH, which is a real share of a 0.01 ETH minimum prize. The scalar
multiplication hasn't been hand-optimised yet; assembly could probably halve it.

## Expected reading

Back of the envelope: a rented RTX 4090 does about 2³³ curve operations a second, for roughly $10
a day. Pollard's rho on an n-bit prime-order curve needs about 0.9·2^(n/2) operations, less a
factor of about √6 from negation and the j = 0 endomorphism. So a 1 ETH prize should buy somewhere
around 110–120 bits today, and doubling the prize should buy about 2 more bits. The site plots
`bits − 2·log₂(prize in ETH)` as the prize-independent line. The public record for a prime-field
curve is about 117 bits.

## Develop

```bash
forge test                                   # needs python3 on PATH (tests use ffi)
python3 tools/canary.py verify-curves        # regenerate and check the curve table
python3 tools/canary.py point <seed> <bits>  # challenge point for a round
python3 tools/canary.py solve <seed> 36      # baby-step giant-step, for small sizes
```

## Open questions

- Fixed curves versus fresh curves per round (see Curves). Fixed is simple and the precomputation
  economics look fine. Fresh curves could be checked on chain (prime order in the Hasse interval
  plus N·P = O), at the cost of a curve-search step each round.
- RANDAO lets the last proposer before the opening block choose between two seeds by withholding.
  That's harmless here because nothing can be precomputed per seed, but it should be written down.
- Whether to add a relayer fee inside the commitment, so a solver with a brand-new, unfunded
  address can have someone else pay the gas.
- An audit before any real funds go in.
