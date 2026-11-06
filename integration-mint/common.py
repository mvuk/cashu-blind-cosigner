"""integration-mint shared bits: paths, ports, bitcoind RPC, the reserve policy (as level2-reserve/run.py)."""
import base64, hashlib, json, os, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ZK = os.path.dirname(HERE)
LR = os.path.join(ZK, 'level2-reserve')
sys.path.insert(0, LR)
from reserve import *  # noqa: F401,F403,E402
from blind import sha, xb, lift_x  # noqa: E402
HERE = os.path.dirname(os.path.abspath(__file__))   # (reserve's star import rebinds HERE)

BUILD = os.path.join(HERE, 'build')
BTC_PORT, COSIGNER_PORT, PRUNE_PORT = 19800, 19810, 19820
COSIGNER_URL = f'http://127.0.0.1:{COSIGNER_PORT}'
PROTOCOL = 'simplicityos-zk/reserve/1'
POLICY = dict(meltCap=200_000, velCap=300_000, windowLen=3600, minOut=330, vault=sha(b'cold-vault'))
RECOVERY_DELAY = 20          # blocks: the pre-signed recovery claim's nLockTime is >= height + this


def rpc(method, *params, wallet=None):
    url = f'http://127.0.0.1:{BTC_PORT}/' + (f'wallet/{wallet}' if wallet else '')
    req = urllib.request.Request(url, data=json.dumps({'jsonrpc': '1.0', 'id': 'm', 'method': method, 'params': list(params)}).encode(),
                                 headers={'content-type': 'application/json',
                                          'authorization': 'Basic ' + base64.b64encode(b'demos:demos').decode()})
    try:
        r = json.loads(urllib.request.urlopen(req, timeout=120).read())
    except urllib.error.HTTPError as e:
        r = json.loads(e.read())
    if r.get('error'):
        raise RuntimeError(f"bitcoind {method}: {r['error'].get('message')}")
    return r['result']


def mine(n=1):
    return rpc('generatetoaddress', n, rpc('getnewaddress', '', 'bech32m', wallet='miner'))


def spk_of(dest: str) -> bytes:
    """A bcrt1p address or a 64-hex x-only key -> the 32-byte key (P2TR only: the circuit pays 5120 <key>)."""
    if len(dest) == 64 and all(ch in '0123456789abcdef' for ch in dest.lower()):
        return bytes.fromhex(dest)
    spk = bytes.fromhex(rpc('validateaddress', dest)['scriptPubKey'])
    assert spk[:2] == b'\x51\x20', 'only P2TR destinations'
    return spk[2:]


def key_balance(key: bytes) -> int:
    r = rpc('scantxoutset', 'start', [f'raw(5120{key.hex()})'])
    return round(r['total_amount'] * 1e8)


def jload(p, d=None):
    try:
        return json.load(open(p))
    except FileNotFoundError:
        return d


def jsave(p, o):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(o, open(p + '.tmp', 'w'), indent=1); os.replace(p + '.tmp', p)


def verifier_program(C: int) -> str:
    """The universal verifier text with this reserve's C pinned (cached; level2-reserve/run.py's naming)."""
    return os.path.join(LR, 'build', 'prog_%s.simpl' % ('%064x' % C)[:16])


def x_of_cosigner() -> bytes:
    from blind import CoSigner
    return xb(CoSigner(COSIGNER_SECRET).X)
