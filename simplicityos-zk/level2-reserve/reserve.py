#!/usr/bin/env python3
"""The blind Cashu reserve: the parties and the protocol (the circuit is circuit/reserve.circom).

    mint (user)   holds the reserve's private policy, its window state and the hidden transactions; proves
    L             the liabilities attester: signs a SALTED COMMITMENT to the mint's outstanding liabilities,
                  Lc = Poseidon(liab, saltL), with a time t, for this reserve
    co-signer     OS core: keeps, per reserve, the current window-state commitment S, L's key and the policy
                  commitment C; checks L's signature and freshness natively; builds the blind view itself
                  engine:  the universal Groth16 verifier (Simplicity), C pinned, bound to the blind view
                  signs blind (s = r + c x) only on accept, then advances S to S_new

One spend, in protocol order:
  1. co-signer -> mint   R (its nonce) and now (its clock)
  2. L -> mint           (Lc, t, sig_L)
  3. mint -> co-signer   c, the proof, S_new, (Lc, t, sig_L)
  4. co-signer           OS core: sig_L valid, now - 600 <= t <= now; view = (c, R, S, S_new, Lc, now)
                         engine: verifier(view) accepts  ->  s;  S := S_new
  5. mint                s' = s + alpha: an ordinary BIP340 signature on the hidden transaction

NOT secure code: dev keys, Python big ints, no constant time (as level 2's blind.py).
"""
import json, os, subprocess
from blind import G, N, add, mul, neg, xb, sha, tagged, challenge, bip340_verify, lift_x, rnd, \
    bip341_sighash, CoSigner, User
from gate_tx import outputs_hash, tx_bytes

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617
FRESH_S = 600                                   # L's record may be at most 600 s old (as cashu-reserve)
LIAB_TAG = 'CashuReserve/liabilities-commit/v1'

COSIGNER_SECRET = int.from_bytes(sha(b'dev co-signer key'), 'big') % N        # dev only (level 2's key)
L_SECRET = int.from_bytes(sha(b'dev liabilities attester L'), 'big') % N      # dev only
Q_SECRET = int.from_bytes(sha(b'dev mint quote key Q'), 'big') % N           # dev only: signs melts
OP_SECRET = int.from_bytes(sha(b'dev reserve operator Op'), 'big') % N       # dev only: signs sweeps
AUTH_TAG = 'CashuReserve/authorise-commit/v1'


def fe(tag: bytes) -> int: return int.from_bytes(sha(tag), 'big') % R_FIELD
def limbs(v): return [str((v >> (64 * i)) & (2**64 - 1)) for i in range(4)]
def hilo(b: bytes): v = int.from_bytes(b, 'big'); return [str(v >> 128), str(v & (2**128 - 1))]


def poseidon(xs):
    js = ("const {buildPoseidon}=require('circomlibjs');buildPoseidon().then(p=>{console.log(p.F.toString(p(%s.map(BigInt))))})"
          % json.dumps([str(x) for x in xs]))
    return int(subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True,
                              cwd=os.path.join(ROOT, 'toolchain')).stdout.strip())


def bip340_sign(secret: int, msg: bytes) -> bytes:
    """Dev BIP340 signing (deterministic nonce, no aux randomness)."""
    P = mul(secret, G)
    d = secret if P[1] % 2 == 0 else N - secret
    k = int.from_bytes(sha(d.to_bytes(32, 'big') + msg), 'big') % N
    Rn = mul(k, G)
    if Rn[1] % 2: k = N - k
    e = challenge(xb(Rn), xb(P), msg)
    return xb(mul(k, G)) + ((k + e * d) % N).to_bytes(32, 'big')


def liab_message(C: int, Lc: int, t: int) -> bytes:
    return tagged(LIAB_TAG, C.to_bytes(32, 'big'), Lc.to_bytes(32, 'big'), t.to_bytes(8, 'little'))


def auth_message(C: int, path: int, Ac: int) -> bytes:
    return tagged(AUTH_TAG, C.to_bytes(32, 'big'), bytes([path]), Ac.to_bytes(32, 'big'))


def blind_view(c: int, R, S_old: int, S_new: int, Lc: int, Ac: int, now: int, path: int) -> dict:
    """What the OS core hands the engine: one 0-sat output, OP_RETURN OP_PUSHDATA1 233
    <c><Rx><Ry><S_old><S_new><Lc><Ac><now u64be><path> (the layout reserve.circom hashes)."""
    spk = (bytes([0x6a, 0x4c, 0xe9]) + c.to_bytes(32, 'big') + xb(R) + R[1].to_bytes(32, 'big')
           + S_old.to_bytes(32, 'big') + S_new.to_bytes(32, 'big') + Lc.to_bytes(32, 'big') + Ac.to_bytes(32, 'big')
           + now.to_bytes(8, 'big') + bytes([path]))
    outs = [(0, spk)]
    return {'tx': tx_bytes(outs).hex(), 'outputs': [[0, spk.hex()]], 'outputs_hash': outputs_hash(outs).hex()}


class Attester:
    """L: reads the mint's books and signs a salted commitment to the outstanding liabilities."""
    def __init__(self):
        self.secret = L_SECRET
        self.X = mul(L_SECRET, G)

    def attest(self, C: int, liab: int, t: int):
        saltL = rnd() % R_FIELD
        Lc = poseidon([liab, saltL])
        return {'Lc': Lc, 't': t, 'sig': bip340_sign(self.secret, liab_message(C, Lc, t)).hex()}, saltL


class Authoriser:
    """Q (the mint's quote key, for melts) or Op (the operator, for sweeps): signs a salted commitment to the
    payment it authorises, Ac = Poseidon(path, x, destHi, destLo, saltA)."""
    def __init__(self, secret: int, path: int):
        self.secret, self.path = secret, path
        self.X = mul(secret, G)

    def authorise(self, C: int, x: int, dest: bytes):
        saltA = rnd() % R_FIELD
        dh, dl = map(int, hilo(dest))
        Ac = poseidon([self.path, x, dh, dl, saltA])
        return {'Ac': Ac, 'path': self.path, 'sig': bip340_sign(self.secret, auth_message(C, self.path, Ac)).hex()}, saltA


class ReserveCoSigner:
    """The co-signer for one reserve. It never sees the transaction, x, dest, bal, liab or the window state:
    only R, c, s, the proof, the program, now, and the opaque commitments S, S_new, Lc."""
    def __init__(self, C: int, S0: int, L_x: bytes, auth_x: dict):
        self.signer = CoSigner(COSIGNER_SECRET)
        self.C, self.S, self.L_x = C, S0, L_x
        self.auth_x = auth_x                    # {0: Q's x-only key (melt), 1: Op's (sweep)}
        self.pending = {}
        self.log = []

    def begin(self, sid: str, now: int):
        R = self.signer.commit(sid)
        self.pending[sid] = (R, now)
        return R, now

    def admit(self, sid: str, rec: dict, auth: dict):
        """The OS core's own checks, before the engine: L's signature and its freshness, and the authorisation
        signature by the key of its path (Q for a melt, Op for a sweep)."""
        R, now = self.pending[sid]
        if auth['path'] not in self.auth_x or not bip340_verify(self.auth_x[auth['path']],
                auth_message(self.C, auth['path'], auth['Ac']), bytes.fromhex(auth['sig'])):
            return False, f"no valid {'quote (Q)' if auth['path'] == 0 else 'operator (Op)'} signature on the authorisation"
        if not bip340_verify(self.L_x, liab_message(self.C, rec['Lc'], rec['t']), bytes.fromhex(rec['sig'])):
            return False, "L's signature on the liabilities commitment does not verify"
        if not (now - FRESH_S <= rec['t'] <= now):
            return False, f"L's record is {now - rec['t']} s old (limit {FRESH_S} s)"
        return True, 'ok'

    def view(self, sid: str, c: int, S_new: int, rec: dict, auth: dict) -> dict:
        R, now = self.pending[sid]
        return blind_view(c, R, self.S, S_new, rec['Lc'], auth['Ac'], now, auth['path'])   # S: its OWN record

    def finish(self, sid: str, c: int, S_new: int, accepted: bool) -> int:
        self.pending.pop(sid)
        s = self.signer.sign(sid, c, approve=lambda _c: accepted)   # raises PermissionError on refuse
        self.S = S_new                                               # the window state advances
        return s


class Mint:
    """The mint (the prover): its reserve coin, private policy and window state."""
    def __init__(self, policy: dict, bal: int, wstart: int):
        self.p = policy
        self.Xx = xb(CoSigner(COSIGNER_SECRET).X)
        self.reserve_key = self.Xx                       # the reserve coin: P2TR key path to the co-signer key X
        self.bal, self.melted, self.wstart = bal, 0, wstart
        self.saltS = rnd() % R_FIELD
        self.saltP = fe(b'reserve policy salt')

    def C(self) -> int:
        p = self.p
        vh, vl = map(int, hilo(p['vault']))
        rh, rl = map(int, hilo(self.reserve_key))
        return poseidon([p['meltCap'], p['velCap'], p['windowLen'], p['minOut'], vh, vl, rh, rl, self.saltP])

    def S(self) -> int: return poseidon([self.melted, self.wstart, self.saltS])

    def next_state(self, x: int, now: int):
        if now >= self.wstart + self.p['windowLen']: return x, now
        return self.melted + x, self.wstart

    def spend(self, path: int, x: int, dest: bytes, now: int, R, rec: dict, saltL: int, liab: int,
              auth: dict, saltA: int, change_to: bytes = None, claim_state=None):
        """Builds the hidden transaction and the circuit input. change_to / claim_state let a dishonest mint
        try to send the change elsewhere or prove from an older window state."""
        melted, wstart, saltS = claim_state or (self.melted, self.wstart, self.saltS)
        spk_in = bytes.fromhex('5120') + self.reserve_key
        outs = [(x, bytes.fromhex('5120') + dest), (self.bal - x, bytes.fromhex('5120') + (change_to or self.reserve_key))]
        m = bip341_sighash(self.bal, spk_in, outs)
        co_X = lift_x(int.from_bytes(self.Xx, 'big'))
        c, st = User(co_X).blind(R, m)
        mN, wN = (x, now) if now >= wstart + self.p['windowLen'] else (melted + x, wstart)
        saltS2 = rnd() % R_FIELD
        S_new = poseidon([mN, wN, saltS2])
        outpoint = bytes(32) + b'\xff\xff\xff\xff'
        p = self.p
        inp = {
            'path': str(path), 'x': str(x), 'dest': hilo(dest), 'bal': str(self.bal), 'locktime': '0',
            'shaPrevouts': hilo(sha(outpoint)), 'shaSpks': hilo(sha(bytes([len(spk_in)]) + spk_in)),
            'shaSeqs': hilo(sha((0xffffffff).to_bytes(4, 'little'))),
            'meltCap': str(p['meltCap']), 'velCap': str(p['velCap']), 'windowLen': str(p['windowLen']), 'minOut': str(p['minOut']),
            'vault': hilo(p['vault']), 'reserve': hilo(self.reserve_key), 'saltP': str(self.saltP),
            'melted': str(melted), 'wstart': str(wstart), 'saltS': str(saltS), 'saltS2': str(saltS2),
            'liab': str(liab), 'saltL': str(saltL), 'saltA': str(saltA), 'now': str(now),
            'alpha': limbs(st['alpha']), 'beta': limbs(st['beta']), 'R': [limbs(R[0]), limbs(R[1])], 'c': limbs(c),
        }
        # the blind view as the mint's proof sees it (what it builds its verifier witness against)
        S_old_claimed = poseidon([melted, wstart, saltS])
        Lc_claimed = poseidon([liab, saltL])
        dh, dl = map(int, hilo(dest))
        Ac_claimed = poseidon([path, x, dh, dl, saltA])
        mint_view = blind_view(c, R, S_old_claimed, S_new, Lc_claimed, Ac_claimed, now, path)
        return {'input': inp, 'c': c, 'st': st, 'm': m, 'S_new': S_new, 'state_new': (mN, wN, saltS2), 'mint_view': mint_view,
                'outs': [[v, s.hex()] for v, s in outs]}

    def settle(self, x: int, state_new):
        self.bal -= x
        self.melted, self.wstart, self.saltS = state_new
