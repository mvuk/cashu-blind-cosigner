"""Level-2 sessions built deterministically, with the level-2 code (blind.py, session.py) and a seeded RNG,
so circuit inputs, challenges and expected roots are reproducible. Used by the unit vectors and the
security tests. Nothing here proves; it builds what the user would feed the circuit.
"""
import functools
import blind
import session as S
from blind import G, N, add, mul, xb, challenge, bip341_sighash, CoSigner, blind_view_tx
from .common import sha, merkle_root, R_FIELD

PREV_VALUE = 200_000
OUTPOINT = bytes(32) + b'\xff\xff\xff\xff'


def cosigner():
    return CoSigner(S.COSIGNER_SECRET)


X = cosigner().X
SPK_IN = bytes.fromhex('5120') + xb(X)


@functools.lru_cache(maxsize=None)
def poseidon(*xs):
    return S.poseidon(list(xs))


def salt_of(tag: bytes):
    return int.from_bytes(sha(tag), 'big') % R_FIELD


def commitment(cap, key: bytes, salt):
    kh, kl = S.hilo(key)
    return poseidon(cap, int(kh), int(kl), salt)


def even(pt):
    return pt[1] % 2 == 0


def message(value, key, locktime=0, outpoint=OUTPOINT):
    return bip341_sighash(PREV_VALUE, SPK_IN, [(value, bytes.fromhex('5120') + key)], lock_time=locktime, outpoint=outpoint)


def blind_for(R, m, rng, parity='even'):
    """The user's blinding of m against nonce R: (alpha, beta, R', c)."""
    while True:
        a, b = rng.scalar(N), rng.scalar(N)
        Rp = add(add(R, mul(a, G)), mul(b, X))
        if Rp is not None and even(Rp) == (parity == 'even'):
            break
    c = (challenge(xb(Rp), xb(X), m) + b) % N
    return a, b, Rp, c


def circuit_input(value, key, locktime, outpoint, cap, salt, alpha, beta, R, c):
    return {
        'value': str(value), 'key': S.hilo(key), 'locktime': str(locktime),
        'shaPrevouts': S.hilo(sha(outpoint)), 'shaAmounts': S.hilo(sha(PREV_VALUE.to_bytes(8, 'little'))),
        'shaSpks': S.hilo(sha(bytes([len(SPK_IN)]) + SPK_IN)), 'shaSeqs': S.hilo(sha((0xffffffff).to_bytes(4, 'little'))),
        'cap': str(cap), 'salt': str(salt),
        'alpha': S.limbs(alpha), 'beta': S.limbs(beta), 'R': [S.limbs(R[0]), S.limbs(R[1])], 'c': S.limbs(c),
    }


def leaf0(c, R):
    return bytes.fromhex(blind_view_tx(c, R)['outputs_hash'])


def instance(app, rng, R=None, value=None, key=None, cap=None, salt=None, locktime=0, outpoint=OUTPOINT, parity='even'):
    """An honest session for `app` (session.py's APPS), any field overridable. Returns everything the tests
    need, including `root`: the public signal the co-signer's program expects for this (c, R) and the app's
    REAL policy commitment."""
    a = S.APPS[app]
    if R is None:
        R = mul(rng.scalar(N), G)
    value = a['pay'] if value is None else value
    key = a['key'] if key is None else key
    cap = a['cap'] if cap is None else cap
    salt = salt_of(a['salt']) if salt is None else salt
    m = message(value, key, locktime, outpoint)
    alpha, beta, Rp, c = blind_for(R, m, rng, parity)
    C_real = commitment(a['cap'], a['key'], salt_of(a['salt']))
    return {
        'app': app, 'R': R, 'm': m, 'alpha': alpha, 'beta': beta, 'Rp': Rp, 'c': c, 'C': C_real,
        'input': circuit_input(value, key, locktime, outpoint, cap, salt, alpha, beta, R, c),
        'root': merkle_root(leaf0(c, R), C_real),
    }
