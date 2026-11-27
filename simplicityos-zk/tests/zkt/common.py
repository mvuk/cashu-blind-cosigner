"""Paths, the engine, the public-signal root, deterministic randomness and the transcript format.

Every test function returns a dict with at least:
    test, level, group, shows, pass, verdict{accepted, ms, error}, blindness{blind, hits}
and writes it to tests/out/<test>.json. A test that documents a known weakness sets `finding` (a short
string); it still PASSes as long as the weakness behaves as documented, so a fix flips it and forces the
test (and tests/SCOPE.md) to be updated.
"""
import hashlib, hmac, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTS = os.path.join(ROOT, 'tests')
OUT = os.path.join(TESTS, 'out')
WORK = os.path.join(TESTS, 'build')                     # scratch files of the tests (gitignored)
L0 = os.path.join(ROOT, 'stage0-gate', 'build')
L1 = os.path.join(ROOT, 'level1-universal', 'build')
L2 = os.path.join(ROOT, 'level2-blind', 'build')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
PRUNE = os.path.join(ROOT, 'tools', 'btcprune', 'target', 'release', 'btcprune')
VERIFY = os.path.join(ROOT, 'tools', 'bip340verify', 'target', 'release', 'bip340verify')
ZK_TIER_WU = 60_000
DEFAULT_WU = 40_000
R_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617

for p in (os.path.join(ROOT, 'level2-blind'), os.path.join(ROOT, 'stage0-gate')):
    if p not in sys.path:
        sys.path.insert(0, p)


def sha(b):
    return hashlib.sha256(b).digest()


def sha_file(path, chunk=1 << 22):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while (b := f.read(chunk)):
            h.update(b)
    return h.hexdigest()


def gateexec(prefix, cmr, tx_json_path, budget=ZK_TIER_WU):
    r = subprocess.run([EXEC, prefix, cmr, tx_json_path, str(budget)], capture_output=True, text=True, check=True)
    return json.loads(r.stdout.strip().splitlines()[-1])


def bip340verify(xonly_hex, msg_hex, sig_hex):
    """libsecp256k1 (rust-bitcoin) BIP340 verification."""
    r = subprocess.run([VERIFY, xonly_hex, msg_hex, sig_hex], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == 'true'


def merkle_root(leaf0: bytes, value: int) -> int:
    """The public signal of every circuit here (public_merkle.circom, depth 1): SHA-256(leaf0 || value as
    32-byte BE) with the top three bits cleared."""
    return int.from_bytes(sha(leaf0 + value.to_bytes(32, 'big')), 'big') & ((1 << 253) - 1)


class DetRng:
    """Deterministic scalars for reproducible sessions: HMAC-SHA256(label, counter) mod n, nonzero."""
    def __init__(self, label: bytes):
        self.key, self.i = sha(b'simplicityos-zk tests/' + label), 0

    def scalar(self, n):
        while True:
            self.i += 1
            v = int.from_bytes(hmac.new(self.key, self.i.to_bytes(8, 'big'), 'sha256').digest(), 'big') % n
            if v:
                return v


def write_tx(name, outs):
    """A gate-shaped transaction file for gateexec (stage0-gate/gate_tx.py's format) in tests/build/."""
    from gate_tx import outputs_hash, tx_bytes
    os.makedirs(WORK, exist_ok=True)
    path = os.path.join(WORK, f'{name}.tx.json')
    json.dump({'tx': tx_bytes(outs).hex(), 'outputs': [[v, s.hex()] for v, s in outs],
               'outputs_hash': outputs_hash(outs).hex()}, open(path, 'w'), indent=1)
    return path


def write_view(name, c, R):
    """The co-signer's level-2 blind view for (c, R), built with the level-2 code itself."""
    from blind import blind_view_tx
    os.makedirs(WORK, exist_ok=True)
    path = os.path.join(WORK, f'{name}.view.json')
    json.dump(blind_view_tx(c, R), open(path, 'w'), indent=1)
    return path


def result(name, level, group, shows, passed, accepted=None, ms=0.0, error='', finding=None, **details):
    t = {'test': name, 'level': level, 'group': group, 'shows': shows,
         'verdict': {'accepted': accepted, 'ms': ms, 'error': error},
         'blindness': {'hits': [], 'blind': True}, 'pass': bool(passed), **details}
    if finding:
        t['finding'] = finding
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f'{name}.json'), 'w') as f:
        json.dump(t, f, indent=1, default=str)
    return t
