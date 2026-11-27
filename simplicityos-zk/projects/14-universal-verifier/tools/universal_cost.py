"""Cost prototype of a universal Groth16 verifier (one public input, the binding root), with the
verifying key moved into the witness.  Built on the unmodified generator in ../sg16 by patching, for
the Sym backend only (no witness is generated; the text is not meant to be compiled):

  - delta's line constants (4 words per step) become witness nodes, one per step;
  - every table lookup (31 window factors of the inputs' term, the tau table of 64) reads its entry from a
    witness node and checks it with a SHA-256 Merkle path whose direction bits are the digit's bits,
    against a root (here a stub constant; in the real program a value fixed by the VK commitment);
  - the delta-line blob is hashed once (22 chunks of 512 bytes) and the VK digest is compared with the
    coin's salted commitment: priced from measured components and added.

    python3 tools/universal_cost.py [vk.json]     (default: the toy key, bound by a tree of depth 1)
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'sg16'))
from groth.core import curve, pairing, snarkjs  # noqa: E402
from groth.core.binding import sha256_64  # noqa: E402
from groth.core.fp import Fp  # noqa: E402
from groth.core.sym import SHA_CTX_W, Sym, is_sym  # noqa: E402
from groth.groth16 import Groth16  # noqa: E402

STATS = {'lookups': 0, 'levels': 0, 'delta_nodes': 0}
_orig_select = curve.Curve.select_const
_orig_words_const = Sym.words_const
DELTA_ROWS: set = set()


def merkle_select(self, word, lo, w, leaves):
    be = self.be
    if not is_sym(be):
        return _orig_select(self, word, lo, w, leaves)
    k = STATS['lookups']
    STATS['lookups'] += 1
    width = sum(256 * len(g) for g in leaves[0])
    entry = be.witness(f'wtab{k}', f'2^{width}', width)
    # leaf hash of the entry: ctx init, add the words, finalize
    h = be.jet('sha_256_ctx_8_init', be.unit(), SHA_CTX_W)
    rest = width
    while rest:
        chunk = 1024 if rest >= 1024 else rest
        h = be.jet(f'sha_256_ctx_8_add_{chunk // 8}', be.pair(h, be.witness(f'wtab{k}_{rest}', f'2^{chunk}', chunk)), SHA_CTX_W)
        rest -= chunk
    h = be.jet('sha_256_ctx_8_finalize', h, 256)
    # w levels, the digit's bits from the least significant up; each level: case on the bit swaps the pair
    for i in range(w):
        sib = be.witness(f'wsib{k}_{i}', '2^256', 256)
        be._push_env(1 + 512)
        try:
            left = sha256_64(be, be.proj('IOH', 256), be.proj('IIH', 256))
            right = sha256_64(be, be.proj('IIH', 256), be.proj('IOH', 256))
            lvl = be.case(left, right)
        finally:
            be._pop_env()
        h = be.comp(be.pair(be.bit(word.e, lo + i), be.pair(h, sib)), lvl)
        STATS['levels'] += 1
    root = be.const(256, 0x5A5A)  # stub: the table root fixed by the VK commitment
    check = be.verify(be.eq256(h, root))
    return be.seq(check, entry)


def delta_words_const(self, values, bits=256):
    if bits == 256 and tuple(values) in DELTA_ROWS:
        k = STATS['delta_nodes']
        STATS['delta_nodes'] += 1
        return self.witness(f'wdelta{k}', '2^1024', 1024)
    return _orig_words_const(self, values, bits)


def cost(vk, depth):
    be = Sym(0)
    g0 = Groth16.__new__(Groth16)  # only to get delta's rows before patching
    pc = pairing.PairingCheck  # noqa: F841
    from groth.core import bn254
    from groth.core.fp import to_mont, P

    lines = pairing.fixed_lines(vk['delta'])
    for cf in lines:
        DELTA_ROWS.add(tuple(to_mont(a % P) for c in cf for a in (c.c0, c.c1)))
    curve.Curve.select_const = merkle_select
    Sym.words_const = delta_words_const
    try:
        g = Groth16(Fp(be), vk, b=pairing.bounds(), depth=depth)
        body = g.program()
    finally:
        curve.Curve.select_const = _orig_select
        Sym.words_const = _orig_words_const
    del g0, bn254
    return 2 * (100 + g.witness_bits()) + body.c, g


if __name__ == '__main__':
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(__file__), '..', 'sg16', 'examples', 'multiplier', 'verification_key.json'
    )
    depth = 1 if len(sys.argv) < 3 else int(sys.argv[2])
    vk = snarkjs.groth16_key(snarkjs.load(path))
    c, g = cost(vk, depth)
    # measured components (tools/merkle_cost.py): 22 chunks of 512 bytes at 14,721 mWU, the delta blob read
    # a second time for hashing (352 words, about 100 + 256 each), the VK digest and its comparison
    extra = 22 * 14721 + 352 * 356 + 20000
    print(f'lookups {STATS["lookups"]}, Merkle levels {STATS["levels"]}, delta witness nodes {STATS["delta_nodes"]}')
    print(f'program (patched generator): {c:,} mWU')
    print(f'+ delta blob hash and VK digest: {extra:,} mWU')
    print(f'universal verifier, total: {c + extra:,} mWU')
    print('parts:', {k: f'{v:,}' for k, v in g.parts.items()})
