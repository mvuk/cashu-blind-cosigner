#!/usr/bin/env python3
"""simplicityos-zk test suite. Each test runs a spend through the co-signer's engine and writes a
transcript to tests/out/<test>.json: what the co-signer received, the proof, the verdict, the co-signer's
signature, and a blindness scan of the co-signer's view (see tests/README.md).

    nix develop -c python3 tests/run.py [test ...]

Level 0 needs stage0-gate built (setup.sh, prove.sh, then btcprune → build/gate_pay.{prog,wit}).
"""
import hashlib, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
G = os.path.join(ROOT, 'stage0-gate', 'build')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
OUT = os.path.join(ROOT, 'tests', 'out')
L0_CMR = '2a55c6df60d3ea84bf6e5e325e91132a6146c0a57717c51559e8174833948f47'
ZK_TIER_WU = 60_000      # proposed ZK ceiling tier
DEFAULT_WU = 40_000      # shepherd's COST_CEILING_MWU / 1000 today


def gateexec(prefix, cmr, tx, budget):
    r = subprocess.run([EXEC, prefix, cmr, tx, str(budget)], capture_output=True, text=True, check=True)
    return json.loads(r.stdout.strip().splitlines()[-1])


def bits(data: bytes) -> str:
    return ''.join(f'{b:08b}' for b in data)


def encodings(name, value):
    """The forms a secret could take in the co-signer's bytes."""
    out = {}
    if isinstance(value, int):
        for n in (8, 32):
            if value < 2 ** (8 * n):
                out[f'{name}:u{8*n}be'] = value.to_bytes(n, 'big')
                out[f'{name}:u{8*n}le'] = value.to_bytes(n, 'little')
    else:
        out[f'{name}:raw'] = value
        out[f'{name}:sha256'] = hashlib.sha256(value).digest()
    return out


def scan(view: dict, secrets: dict):
    """Search every secret, in every encoding, at every bit offset of every byte string in the view
    (Simplicity witnesses are bit streams, so values need not be byte-aligned). Secrets shorter than
    8 bytes are skipped as meaningless to search for."""
    hay = {k: bits(v) for k, v in view.items()}
    hits = []
    for sname, sval in secrets.items():
        for ename, enc in encodings(sname, sval).items():
            if len(enc) < 8 or (isinstance(sval, int) and sval < 2**64):
                continue  # low entropy: a match would mean nothing
            needle = bits(enc)
            for field, h in hay.items():
                if needle in h:
                    hits.append({'secret': ename, 'found_in': field, 'bit_offset': h.index(needle)})
    return hits


def write(name, t):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f'{name}.json'), 'w') as f:
        json.dump(t, f, indent=1)


def l0_common():
    prog = open(f'{G}/gate_pay.prog', 'rb').read()
    wit = open(f'{G}/gate_pay.wit', 'rb').read()
    pay = json.load(open(f'{G}/pay.tx.json'))
    proof = json.load(open(f'{G}/proof.json'))
    public = json.load(open(f'{G}/public.json'))
    view = {'program': prog, 'witness': wit, 'transaction': bytes.fromhex(pay['tx'])}
    # level 0 secrets: the circuit's private inputs (a, b) and its public value c, plus the app identity
    # (the verifying key's delta point, which is baked into the program as constants)
    vk = json.load(open(f'{G}/verification_key.json'))
    delta_x = int(vk['vk_delta_2'][0][0])
    inp = json.load(open(f'{G}/input.json'))
    secrets = {'private_a': int(inp['a']), 'private_b': int(inp['b']), 'public_value_c': int(inp['c']),
               'app_vk_delta_x': delta_x}
    return prog, wit, pay, proof, public, view, secrets


def transcript(name, level, what, view, proof, public, verdict, secrets, expect_accept):
    hits = scan(view, secrets)
    t = {
        'test': name, 'level': level, 'shows': what,
        'cosigner_view': {k: {'bytes': len(v), 'sha256': hashlib.sha256(v).hexdigest()} for k, v in view.items()},
        'proof': {'pi_a': proof['pi_a'][:2], 'public_signal': public},
        'verdict': verdict,
        'secrets': sorted(secrets),
        'blindness': {'hits': hits, 'blind': not hits},
        'pass': verdict['accepted'] == expect_accept,
    }
    write(name, t)
    return t


def l0_gate_accept():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    v = gateexec(f'{G}/gate_pay', L0_CMR, f'{G}/pay.tx.json', ZK_TIER_WU)
    t = transcript('l0_gate_accept', 0, 'a valid proof bound to the payment is accepted and the co-signer signs',
                   view, proof, public, v, secrets, True)
    t['pass'] = t['pass'] and v['cosigner_signature']['verifies']
    write('l0_gate_accept', t)
    return t


def l0_gate_redirect():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    red = json.load(open(f'{G}/redirect.tx.json'))
    view['transaction'] = bytes.fromhex(red['tx'])
    v = gateexec(f'{G}/gate_pay', L0_CMR, f'{G}/redirect.tx.json', ZK_TIER_WU)
    return transcript('l0_gate_redirect', 0, 'the same proof on a transaction paying elsewhere is refused',
                      view, proof, public, v, secrets, False)


def l0_gate_tampered():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    w = bytearray(wit); w[len(w) // 2] ^= 1
    open(f'{G}/tamp.prog', 'wb').write(prog); open(f'{G}/tamp.wit', 'wb').write(bytes(w))
    view['witness'] = bytes(w)
    v = gateexec(f'{G}/tamp', L0_CMR, f'{G}/pay.tx.json', ZK_TIER_WU)
    return transcript('l0_gate_tampered', 0, 'a flipped proof bit is refused', view, proof, public, v, secrets, False)


def l0_gate_ceiling():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    v = gateexec(f'{G}/gate_pay', L0_CMR, f'{G}/pay.tx.json', DEFAULT_WU)
    return transcript('l0_gate_ceiling', 0, "refused at today's 40,000 WU ceiling (accepted at the ZK tier: l0_gate_accept)",
                      view, proof, public, v, secrets, False)


TESTS = {f.__name__: f for f in (l0_gate_accept, l0_gate_redirect, l0_gate_tampered, l0_gate_ceiling)}

if __name__ == '__main__':
    names = sys.argv[1:] or list(TESTS)
    ok = True
    for n in names:
        t = TESTS[n]()
        ok &= t['pass']
        v = t['verdict']
        sig = '  signed ✓' if v.get('cosigner_signature') not in (None, 'null') and v['accepted'] else ''
        blind = 'blind' if t['blindness']['blind'] else 'NOT blind: ' + ', '.join(sorted({h['secret'] for h in t['blindness']['hits']}))
        print(f"{'PASS' if t['pass'] else 'FAIL'}  {n:22s} accepted={v['accepted']!s:5s} {v['ms']:6.1f} ms{sig}  | {blind}")
    sys.exit(0 if ok else 1)
