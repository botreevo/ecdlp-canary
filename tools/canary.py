#!/usr/bin/env python3
"""ECDLP Canary reference tool. Pure Python, no dependencies.

Subcommands:
  gen-curves [out.json]        Generate the curve table (32..256 bits) and its Merkle root.
  verify-curves [curves.json]  Re-check every curve in the table from scratch.
  point <seed> <bits>          Print the challenge point for a round seed.
  solve <seed> <bits>          Solve a (small) challenge by baby-step giant-step.
  commitment <round> <bits> <k> <recipient> <salt>
                               Print the commitment hash to submit with commit().

  ffi-curve <bits>             ABI-encoded curve + Merkle proof (for forge tests).
  ffi-solve <seed> <bits>      ABI-encoded solution k (for forge tests).
  ffi-point <seed> <bits>      ABI-encoded challenge point (for forge tests).
  ffi-mul <bits> <k>           ABI-encoded k*G (for forge tests).

The curve family: for each size n, the curve y^2 = x^3 + b over the largest
prime p < 2^n with p = 7 (mod 12), using the smallest b > 0 that gives a prime
group order. That is the shape of secp256k1 (j-invariant 0, prime order, with
the same GLV endomorphism attackers get to use). p = 3 (mod 4) gives cheap
square roots; p = 1 (mod 3) keeps the curve ordinary (p = 2 mod 3 would make
it supersingular and weak to MOV).
"""
import json
import os
import random
import sys

MIN_BITS, MAX_BITS = 32, 256

# ---------------------------------------------------------------- keccak256

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def _f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)]
             for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    data = bytearray(data) + b"\x01"
    data += b"\x00" * (-len(data) % rate)
    data[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(data), rate):
        block = data[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def h256(*words) -> int:
    """keccak256(abi.encode(uint256...)) as an integer."""
    return int.from_bytes(keccak256(b"".join(w.to_bytes(32, "big") for w in words)), "big")


# ---------------------------------------------------------------- number theory

def is_prime(n: int) -> bool:
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    for q in small:
        if n % q == 0:
            return n == q
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in small:  # deterministic far beyond 2^64; overwhelming confidence at 256 bits
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def isqrt(n: int) -> int:
    import math
    return math.isqrt(n)


def cornacchia3(p: int):
    """Solve p = a^2 + 3 b^2 (p = 1 mod 3, p = 3 mod 4)."""
    r = pow(p - 3, (p + 1) // 4, p)  # sqrt(-3) mod p
    assert r * r % p == p - 3
    if r < p // 2:
        r = p - r
    a, b = p, r
    lim = isqrt(p)
    while b > lim:
        a, b = b, a % b
    rem = p - b * b
    assert rem % 3 == 0
    c = isqrt(rem // 3)
    assert b * b + 3 * c * c == p
    return b, c


# ---------------------------------------------------------------- curve arithmetic (affine)

INF = None


def add(P, Q, p):
    if P is INF:
        return Q
    if Q is INF:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return INF
        lam = 3 * x1 * x1 * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


def mul(k, P, p):
    R = INF
    while k:
        if k & 1:
            R = add(R, P, p)
        P = add(P, P, p)
        k >>= 1
    return R


def hash_to_point(seed: int, bits: int, p: int, b: int):
    """Must match CurveMath.hashToPoint in Solidity."""
    ctr = 0
    while True:
        h = h256(seed, bits, ctr)
        x = h % p
        rhs = (x * x * x + b) % p
        if rhs != 0:
            y = pow(rhs, (p + 1) // 4, p)
            if y * y % p == rhs:
                if (y & 1) != (h >> 255):
                    y = p - y
                return x, y
        ctr += 1


GENERATOR_SEED = int.from_bytes(keccak256(b"ecdlp-canary generator v1"), "big")


def find_curve(bits: int):
    p = (1 << bits) - 1
    p -= (p - 7) % 12
    while True:
        if is_prime(p):
            a, c = cornacchia3(p)
            # The six sextic twists y^2 = x^3 + b have these six orders.
            orders = {p + 1 - t for t in (2 * a, -2 * a, a + 3 * c, -(a + 3 * c), a - 3 * c, -(a - 3 * c))}
            prime_orders = sorted(n for n in orders if is_prime(n) and n != p and embedding_ok(p, n))
            for b in range(1, 64) if prime_orders else ():
                order = curve_order(p, b, prime_orders)
                if order:
                    G = hash_to_point(GENERATOR_SEED, bits, p, b)
                    assert mul(order, G, p) is INF
                    return dict(bits=bits, p=p, b=b, n=order, gx=G[0], gy=G[1])
        p -= 12


def curve_order(p, b, prime_candidates):
    """Return the candidate that is the group order of y^2 = x^3 + b, if any.

    For a prime n in the Hasse interval, n*P = O for one point P != O proves #E = n.
    """
    rng = random.Random(p * 1000 + b)
    while True:
        x = rng.randrange(p)
        rhs = (x ** 3 + b) % p
        y = pow(rhs, (p + 1) // 4, p)
        if rhs != 0 and y * y % p == rhs:
            break
    for n in prime_candidates:
        if mul(n, (x, y), p) is INF:
            return n
    return None


def embedding_ok(p, n, kmax=100):
    return all(pow(p, k, n) != 1 for k in range(1, kmax + 1))


# ---------------------------------------------------------------- Merkle tree (sorted pairs, OpenZeppelin style)

def leaf(c):
    return h256(c["bits"], c["p"], c["b"], c["n"], c["gx"], c["gy"])


def merkle(leaves):
    layers = [leaves]
    while len(layers[-1]) > 1:
        cur, nxt = layers[-1], []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                lo, hi = sorted((cur[i], cur[i + 1]))
                nxt.append(h256(lo, hi))
            else:
                nxt.append(cur[i])
        layers.append(nxt)
    return layers


def proof(layers, idx):
    out = []
    for layer in layers[:-1]:
        sib = idx ^ 1
        if sib < len(layer):
            out.append(layer[sib])
        idx //= 2
    return out


# ---------------------------------------------------------------- table I/O

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TABLE = os.path.join(HERE, "..", "curves", "curves.json")


def load(path=DEFAULT_TABLE):
    with open(path) as f:
        t = json.load(f)
    for c in t["curves"]:
        for k in ("p", "b", "n", "gx", "gy"):
            c[k] = int(c[k], 16)
    return t


def curve_for(t, bits):
    return t["curves"][bits - t["minBits"]]


def gen_curves(out):
    curves = []
    for bits in range(MIN_BITS, MAX_BITS + 1):
        c = find_curve(bits)
        curves.append(c)
        print(f"{bits:3d} bits: b={c['b']}", file=sys.stderr)
    layers = merkle([leaf(c) for c in curves])
    root = layers[-1][0]
    table = {
        "description": "ECDLP Canary curve table: y^2 = x^3 + b over the largest p < 2^bits with "
                       "p = 7 mod 12 and smallest b giving prime order. See tools/canary.py.",
        "generatorSeed": "keccak256('ecdlp-canary generator v1')",
        "minBits": MIN_BITS,
        "maxBits": MAX_BITS,
        "merkleRoot": "0x%064x" % root,
        "curves": [dict(c, **{k: hex(c[k]) for k in ("p", "b", "n", "gx", "gy")}) for c in curves],
    }
    with open(out, "w") as f:
        json.dump(table, f, indent=1)
        f.write("\n")
    print(hex(root))


def verify_curves(path):
    t = load(path)
    for c in t["curves"]:
        bits, p, b, n = c["bits"], c["p"], c["b"], c["n"]
        assert p < 1 << bits <= 2 * p and p % 12 == 7 and is_prime(p), bits
        assert is_prime(n) and n != p and abs(p + 1 - n) <= 2 * isqrt(p) + 1, bits
        assert embedding_ok(p, n), bits
        G = (c["gx"], c["gy"])
        assert G == hash_to_point(GENERATOR_SEED, bits, p, b), bits
        assert mul(n, G, p) is INF, bits
        # n prime, in the Hasse interval and n*G = O  =>  #E = n (cofactor 1).
        assert find_curve(bits) == {k: c[k] for k in ("bits", "p", "b", "n", "gx", "gy")}, bits
    root = merkle([leaf(c) for c in t["curves"]])[-1][0]
    assert "0x%064x" % root == t["merkleRoot"]
    print(f"ok: {len(t['curves'])} curves, root 0x{root:064x}")


def bsgs(G, Q, n, p):
    m = isqrt(n) + 1
    table = {}
    P = INF
    for j in range(m):
        table[P] = j
        P = add(P, G, p)
    step = mul(n - m, G, p)  # -m*G
    R = Q
    for i in range(m):
        if R in table:
            return (i * m + table[R]) % n
        R = add(R, step, p)
    raise ValueError("no solution")


def abi_words(*vals):
    return "0x" + "".join(v.to_bytes(32, "big").hex() for v in vals)


def main(argv):
    cmd, args = argv[0], argv[1:]
    if cmd == "gen-curves":
        gen_curves(args[0] if args else DEFAULT_TABLE)
    elif cmd == "verify-curves":
        verify_curves(args[0] if args else DEFAULT_TABLE)
    elif cmd == "ffi-mul":
        bits, k = int(args[0]), int(args[1], 0)
        c = curve_for(load(), bits)
        P = mul(k, (c["gx"], c["gy"]), c["p"])
        print(abi_words(*P))
    elif cmd in ("point", "ffi-point", "solve", "ffi-solve"):
        seed, bits = int(args[0], 0), int(args[1])
        c = curve_for(load(), bits)
        Q = hash_to_point(seed, bits, c["p"], c["b"])
        if cmd == "point":
            print(json.dumps({"x": hex(Q[0]), "y": hex(Q[1])}))
            return
        if cmd == "ffi-point":
            print(abi_words(*Q))
            return
        k = bsgs((c["gx"], c["gy"]), Q, c["n"], c["p"])
        print(abi_words(k) if cmd == "ffi-solve" else k)
    elif cmd == "commitment":
        rnd, bits, k, rcpt, salt = (int(a, 0) for a in args)
        print("0x%064x" % h256(rnd, bits, k, rcpt, salt))
    elif cmd == "ffi-curve":
        bits = int(args[0])
        t = load()
        c = curve_for(t, bits)
        pf = proof(merkle([leaf(x) for x in t["curves"]]), bits - t["minBits"])
        # abi.encode(uint256 bits, p, b, n, gx, gy, bytes32[] proof)
        head = [c["bits"], c["p"], c["b"], c["n"], c["gx"], c["gy"], 7 * 32]
        print(abi_words(*head, len(pf), *pf))
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:] or ["help"])
