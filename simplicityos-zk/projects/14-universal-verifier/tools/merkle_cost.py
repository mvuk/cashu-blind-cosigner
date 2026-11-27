"""Static cost (generator's Sym model) of the pieces a VK-in-witness verifier adds:
a Merkle level with a direction bit, a leaf hash of a 4-word table entry, and hashing the delta-line blob."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'sg16'))
from groth.core.sym import Sym, SHA_CTX_W
from groth.core.binding import sha256_64

# one level: env = (bit, (h, sib)); case on the bit swaps the order
be = Sym(1 + 512)
def level_body():
    h, s = be.proj('IOH', 256), be.proj('IIH', 256)
    # case: the branch sees (1, (h, s)); left: sha(h||s), right: sha(s||h)
    l = sha256_64(be, be.proj('IOH', 256), be.proj('IIH', 256))
    r = sha256_64(be, be.proj('IIH', 256), be.proj('IOH', 256))
    return be.case(l, r)
lv = level_body()
print('merkle level (case + 2 compressions), env 513 bits:', lv.c)

# leaf of a 4-word entry (1024 bits): ctx init, add_128, finalize
be2 = Sym(1024)
h = be2.jet('sha_256_ctx_8_init', be2.unit(), SHA_CTX_W)
h = be2.jet('sha_256_ctx_8_add_128', be2.pair(h, be2.iden()), SHA_CTX_W)
f = be2.jet('sha_256_ctx_8_finalize', h, 256)
print('leaf hash of a 4-word entry:', f.c)

# delta lines: 88 steps x 4 words = 352 words = 22 chunks of 16 words (512 bytes)
be3 = Sym(512 * 8)
h = be3.jet('sha_256_ctx_8_init', be3.unit(), SHA_CTX_W)
c1 = be3.jet('sha_256_ctx_8_add_512', be3.pair(h, be3.iden()), SHA_CTX_W)
print('one 512-byte chunk absorbed (env = that chunk):', c1.c - h.c, ' x22 =', 22 * (c1.c - h.c))
