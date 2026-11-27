#!/usr/bin/env python3
"""Route test of the compiled co-signer (no stack, no proofs): register, commit, the nonce guard per
(key, stage, output), the native OS-core checks (Q/Op on Ac, L on (C, Lc, t), 600 s freshness), Ac replay,
and that an engine refusal leaves S where it was. Starts `demo-cosigner single` on 127.0.0.1:19937 with a copy of
integration's regtest root seed (the root the circuits pin), stops it at the end.
    python3 tests/test_route.py      (exit 0 = all pass)"""
import hashlib, json, os, secrets, shutil, signal, subprocess, sys, tempfile, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); ROUTE = os.path.dirname(HERE)
ZK = os.path.abspath(os.path.join(ROUTE, '..', '..', '..'))
for p in (os.path.join(ZK, 'integration', 'l2'), os.path.join(ZK, 'level2-reserve')):
    sys.path.insert(0, p)
import keys                                                              # noqa: E402
from reserve import bip340_sign, liab_message, auth_message, L_SECRET, Q_SECRET, OP_SECRET  # noqa: E402
from blind import mul, G, xb, tagged                                     # noqa: E402

BIN = os.path.join(ROUTE, 'build', 'target', 'demos', 'release', 'demo-cosigner')
SEED = os.path.join(ZK, 'integration', 'build', 'shepherd', '.quickstart', 'run', 'cells', 'zk-off', 'root.seed')
PORT = 19937; URL = f'http://127.0.0.1:{PORT}'
RESERVE_ENGINE = '00259acadc37aa4e40d4006432a31207f7b1b681ae6ccdbfdb3591fb4699f372'
BLIND_ENGINE = '9becba1343657a92b38c5e179d920b7dacdb298ce7a0490351a38de9d3fd76b2'
PROTOCOL = 'simplicityos-zk/blind/1'
fails = []


def post(path, body):
    req = urllib.request.Request(URL + path, data=json.dumps(body).encode(), headers={'content-type': 'application/json'})
    try:
        return 200, json.loads(urllib.request.urlopen(req, timeout=60).read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b'{}')


def check(name, cond, detail=''):
    print(('PASS ' if cond else 'FAIL ') + name + ('' if cond else f'  -- {detail}'))
    if not cond: fails.append(name)


def h(i): return '%064x' % i


def main():
    tmp = tempfile.mkdtemp(prefix='route-test-')
    shutil.copy(SEED, os.path.join(tmp, 'root.seed'))
    env = dict(os.environ, ZK_BLIND_STORE=os.path.join(tmp, 'store'), ZK_BLIND_VIEW_HELPER=os.path.join(ROUTE, 'l2', 'cosigner_view.py'),
               ZK_BLIND_LOG=os.path.join(tmp, 'blind.jsonl'), ZK_RESERVE_DEV_CLOCK='1', ZK_BLIND_OWN_CMR='00' * 32)
    proc = subprocess.Popen([BIN, 'single', '--listen', f'127.0.0.1:{PORT}', '--engines', 'simplicityos-zk',
                             '--seed-file', os.path.join(tmp, 'root.seed'), '--log', os.path.join(tmp, 'cosigner.jsonl')],
                            env=env, stdout=subprocess.DEVNULL, stderr=open(os.path.join(tmp, 'cosigner.stderr'), 'w'))
    try:
        for _ in range(100):
            try:
                xp = json.loads(urllib.request.urlopen(URL + '/public-key', timeout=1).read()); break
            except Exception:  # noqa: BLE001
                time.sleep(0.2)
        root = xp['xpub'] if isinstance(xp, dict) and 'xpub' in xp else json.load(open(os.path.join(ZK, 'integration', 'build', 'shepherd', '.quickstart', 'run', 'cells', 'zk-off', 'identity.json')))['xpub']
        cmrs = {k: secrets.token_hex(32) for k in ('own', 'vtxo', 'cp')}
        prog = list(hashlib.sha256(bytes.fromhex(cmrs['own'] + cmrs['vtxo'] + cmrs['cp'])).digest())
        rspk = '5120' + secrets.token_hex(32)
        u = secrets.randbelow(2**255) + 1
        U = keys.ser(mul(u, G))
        key = {'program': {'evaluator': RESERVE_ENGINE, 'program': prog, 'parameters': list(bytes.fromhex(rspk))}, 'root': root, 'user_pubkey': U.hex()}
        A = keys.ser(mul(secrets.randbelow(2**255) + 1, G)).hex()
        Cpol = secrets.randbelow(2**250)
        Lx, Qx, Opx = (xb(mul(s, G)).hex() for s in (L_SECRET, Q_SECRET, OP_SECRET))
        reg = {'protocol': PROTOCOL, 'key': key, 'C': h(Cpol), 'S0': h(7), 'L_x': Lx, 'Q_x': Qx, 'Op_x': Opx, 'recovery_spk': rspk, 'cmrs': cmrs}
        c0, r = post('/v1/reserve/register', reg); check('register', c0 == 200, r)
        jkey = r.get('registered')
        c1, r = post('/v1/reserve/register', reg); check('re-register refused (S never reset)', c1 == 403, r)
        bad = dict(reg, cmrs=dict(cmrs, cp=secrets.token_hex(32)))
        c1, r = post('/v1/reserve/register', dict(bad, key=dict(key, user_pubkey=keys.ser(mul(5, G)).hex())))
        check('register refused: program does not commit to the verifiers', c1 == 403 and 'verifiers' in r.get('error', ''), r)

        def commit(stage, output=0, k=key):
            return post('/v1/blind/commit', {'protocol': PROTOCOL, 'key': k, 'server': A, 'exit_delta': 12, 'expiry': 300,
                                             'stage': stage, 'output': output, 'com': secrets.token_hex(31).rjust(64, '0')})
        c, v1 = commit('vtxo-reserve'); check('commit vtxo-reserve', c == 200 and 'now' in v1 and v1.get('window_S') == h(7), v1)
        c, r = commit('vtxo-reserve'); check('ROS guard: second vtxo-reserve nonce refused', c == 409, r)
        c, p0 = commit('cp-reserve', 0); check('commit cp-reserve output 0 (payment)', c == 200, p0)
        c, p1 = commit('cp-reserve', 1); check('commit cp-reserve output 1 (change) while 0 is open', c == 200, p1)
        c, r = commit('cp-reserve', 1); check('ROS guard: second cp-reserve output 1 refused', c == 409, r)
        c, r = commit('vtxo-reserve', 1); check('output 1 only for cp-reserve', c == 409, r)
        c, r = commit('vtxo'); check('reserve key refused at a plain blind stage', c == 409, r)
        c, o = commit('own-reserve'); check('commit own-reserve', c == 200, o)
        other = dict(key, user_pubkey=keys.ser(mul(9, G)).hex())
        c, r = commit('vtxo-reserve', k=other); check('unregistered reserve refused', c == 409 and 'unknown reserve' in r.get('error', ''), r)
        blindkey = dict(key, program=dict(key['program'], evaluator=BLIND_ENGINE))
        c, r = commit('cp-reserve', k=blindkey); check('blind-tier key refused at a reserve stage', c == 409, r)

        now = v1['now']
        Lc, Ac = secrets.randbelow(2**250), secrets.randbelow(2**250)
        def rec(t, Lc=Lc, sk=L_SECRET): return {'Lc': h(Lc), 't': t, 'sig': bip340_sign(sk, liab_message(Cpol, Lc, t)).hex()}
        def auth(path=0, sk=Q_SECRET, Ac=Ac): return {'Ac': h(Ac), 'path': path, 'sig': bip340_sign(sk, auth_message(Cpol, path, Ac)).hex()}
        def sign(sess, rec_, auth_, S_new=h(11)):
            return post('/v1/blind/sign', {'protocol': PROTOCOL, 'session': sess['session'], 'c': h(5), 'envelope': '00',
                                           'S_new': S_new, 'rec': rec_, 'auth': auth_})
        c, r = sign(v1, rec(now), auth(sk=OP_SECRET)); check('os-core: Op key on a melt (path 0) refused', c == 403 and 'quote (Q)' in r.get('error', ''), r)
        c, r = sign(v1, rec(now), auth()); check('a consumed nonce never signs again', c == 403 and 'already used' in r.get('error', ''), r)
        c, v = commit('vtxo-reserve')
        c, r = sign(v, rec(v['now'] - 601), auth()); check('os-core: L record 601 s old refused', c == 403 and '601 s old' in r.get('error', ''), r)
        c, v = commit('vtxo-reserve')
        c, r = sign(v, rec(v['now'], sk=Q_SECRET), auth()); check("os-core: L's signature by the wrong key refused", c == 403 and "L's signature" in r.get('error', ''), r)
        c, v = commit('vtxo-reserve')
        c, r = sign(v, rec(v['now'] - 599), auth()); check('valid Q + fresh L -> the reserve engine judges the reserve view (junk proof refused)', c == 403 and 'proof refused' in r.get('error', '') and 'only blind views' not in r.get('error', ''), r)
        c, i = post('/v1/reserve/info', {'key': jkey}); check('S unchanged after refusals', i.get('S') == h(7), i)
        c, r = sign(p0, rec(now), auth(path=1, sk=OP_SECRET)); check('cp-reserve: sweep auth with Op reaches the reserve engine', c == 403 and 'proof refused' in r.get('error', '') and 'only blind views' not in r.get('error', ''), r)
        c, ck = post('/dev/clock', {'advance': 700}); check('dev clock', c == 200 and ck['now'] >= now + 700, ck)
        c, v = commit('vtxo-reserve')
        c, r = sign(v, rec(now), auth()); check('os-core: freshness against the advanced clock', c == 403 and 'old' in r.get('error', ''), r)
        c, r = post('/v1/blind/cancel', {'protocol': PROTOCOL, 'session': p1['session']}); check('cancel', r.get('cancelled') is True, r)
        c, r = commit('cp-reserve', 1); check('after cancel the slot reopens', c == 200, r)
    finally:
        proc.send_signal(signal.SIGTERM); proc.wait(timeout=10)
    print(f'{"ALL PASS" if not fails else "FAILED: " + ", ".join(fails)}   (logs: {tmp})')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
