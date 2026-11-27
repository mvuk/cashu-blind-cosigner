#!/usr/bin/env python3
"""The reserve co-signer, as a daemon (port 19810): level2-reserve's OS core + the SimplicityOS engine (gateexec:
libsimplicity C, Bitcoin jets, 60,000 WU), signing blind with the co-signer key X.

Routes (JSON in, JSON out; every request body is logged verbatim to build/cosigner-received.jsonl):
  POST /v1/reserve/register {C, S0, L_x, Q_x, Op_x, recovery_spk}   the per-reserve record (keyed by reserve id; several reserves may share C)
  POST /v1/reserve/commit   {C}                       -> {session, R: [x, y], now}   (one open nonce per reserve)
  POST /v1/reserve/sign     {session, c, S_new, rec: {Lc, t, sig}, auth: {Ac, path, sig}, envelope}
                            OS core: sig_Q/sig_Op on Ac, sig_L on (C, Lc, t), t within 600 s of its own clock;
                            blind view from ITS OWN S and clock; engine; s = r + c x; S := S_new   -> {s} | 403
  POST /v1/reserve/cancel  {session}                 the client could not prove: the nonce is dropped, never used
  POST /v1/reserve/recovery {C, tx_hex, prevout_value} the pre-signed recovery claim (NOT blind: one output, all of
                            the value, to the committed recovery script, nLockTime >= height + 20)  -> {sig}
  GET  /v1/reserve/info?C=  {S, X, cmr}
  POST /dev/clock {advance}  only with COSIGNER_DEV_CLOCK=1 (M1's synthetic times, as cashu-reserve's M1)
State: build/cosigner/state.json (S per reserve, the clock offset). Nonces live only in memory: after a restart
every open session is refused.
"""
import json, os, secrets, socket, subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa: F401,F403
from blind import CoSigner, bip340_verify, bip341_sighash, mul, G, N  # noqa: E402

STATE = os.path.join(BUILD, 'cosigner', 'state.json')
RECV = os.path.join(BUILD, 'cosigner-received.jsonl')
WORK = os.path.join(BUILD, 'cosigner', 'work')
GATEEXEC = os.path.join(ZK, 'tools', 'gateexec', 'target', 'release', 'gateexec')
DEV_CLOCK = os.environ.get('COSIGNER_DEV_CLOCK') == '1'
os.makedirs(WORK, exist_ok=True)
signer = CoSigner(COSIGNER_SECRET)
lock = threading.Lock()
open_sessions = {}          # session -> (C, R, now)


def log(*a): print('[cosignerd]', *a, file=sys.stderr, flush=True)
def state(): return jload(STATE, {'reserves': {}, 'clock_offset': 0})
def now(): return int(time.time()) + state()['clock_offset']


def prune_cmr():
    with socket.create_connection(('127.0.0.1', PRUNE_PORT), timeout=60) as s:
        s.sendall(b'cmr reserve\n'); return json.loads(s.recv(4096))['cmr']


def register(b):
    st = state()
    C, rid = b['C'], b.get('reserve', b['C'])
    st['reserves'][rid] = {'C': C, 'S': b['S0'], 'L_x': b['L_x'], 'auth_x': {'0': b['Q_x'], '1': b['Op_x']},
                         'recovery_spk': b['recovery_spk'], 'cmr': prune_cmr(), 'registered': now()}
    jsave(STATE, st)
    return {'registered': rid, 'C': C, 'cmr': st['reserves'][rid]['cmr'], 'X': xb(signer.X).hex()}


def commit(b):
    C = b.get('reserve', b.get('C'))
    if C not in state()['reserves']:
        return 403, {'error': 'unknown reserve'}
    if any(v[0] == C for v in open_sessions.values()):
        return 409, {'error': 'ROS guard: this reserve already has an open nonce'}
    sid = secrets.token_hex(16)
    R = signer.commit(sid)
    t = now()
    open_sessions[sid] = (C, R, t)
    return 200, {'protocol': PROTOCOL, 'session': sid, 'R': ['%064x' % R[0], '%064x' % R[1]], 'now': t}


def sign(b):
    sid = b['session']
    if sid not in open_sessions:
        return 403, {'error': 'session refused: unknown, used, or lost in a restart'}
    C, R, t = open_sessions.pop(sid)
    rec_ = state()['reserves'][C]
    Ci = int(rec_['C'], 16)
    rec, auth = b['rec'], b['auth']
    rec['Lc'], auth['Ac'], path = int(rec['Lc'], 16), int(auth['Ac'], 16), int(auth['path'])

    def refuse(stage, why):
        signer.sessions.pop(sid, None)
        log(f'refuse {sid[:8]} ({stage}): {why}')
        return 403, {'error': why, 'stage': stage}
    # ---- OS core, natively
    ax = rec_['auth_x'].get(str(path))
    if ax is None or not bip340_verify(bytes.fromhex(ax), auth_message(Ci, path, auth['Ac']), bytes.fromhex(auth['sig'])):
        return refuse('os-core', f"no valid {'quote (Q)' if path == 0 else 'operator (Op)'} signature on the authorisation")
    if not bip340_verify(bytes.fromhex(rec_['L_x']), liab_message(Ci, rec['Lc'], int(rec['t'])), bytes.fromhex(rec['sig'])):
        return refuse('os-core', "L's signature on the liabilities commitment does not verify")
    if not (t - FRESH_S <= int(rec['t']) <= t):
        return refuse('os-core', f"L's record is {t - int(rec['t'])} s old (limit {FRESH_S} s)")
    # ---- the blind view, from its own S and clock
    S_old, S_new = int(rec_['S'], 16), int(b['S_new'], 16)
    view = blind_view(int(b['c'], 16), R, S_old, S_new, rec['Lc'], auth['Ac'], t, path)
    env = bytes.fromhex(b['envelope'])
    assert env[:5] == b'SMPL\x01'
    n = int.from_bytes(env[5:9], 'little')
    w = os.path.join(WORK, sid)
    open(w + '.prog', 'wb').write(env[9:9 + n]); open(w + '.wit', 'wb').write(env[9 + n:])
    json.dump(view, open(w + '.view.json', 'w'))
    r = subprocess.run([GATEEXEC, w, rec_['cmr'], w + '.view.json', '60000'], capture_output=True, text=True)
    try:
        verdict = json.loads(r.stdout.strip().splitlines()[0]); verdict.pop('cosigner_signature', None)
    except Exception:  # noqa: BLE001
        verdict = {'accepted': False, 'error': (r.stderr or r.stdout)[-300:]}
    if verdict.get('accepted') is not True:
        return refuse('engine', f"program refused: {verdict.get('error')}")
    s = signer.sign(sid, int(b['c'], 16), approve=lambda _c: True)
    with lock:
        st = state(); st['reserves'][C]['S'] = '%064x' % S_new; jsave(STATE, st)
    log(f'signed {sid[:8]} blind; S advanced; engine {verdict}')
    return 200, {'s': '%064x' % s, 'engine': verdict}


def parse_tx(h):
    t = bytes.fromhex(h); i = 4
    assert t[i] == 1; i += 1
    outpoint = t[i:i + 36]; i += 36; assert t[i] == 0; i += 1
    seq = int.from_bytes(t[i:i + 4], 'little'); i += 4
    no = t[i]; i += 1; outs = []
    for _ in range(no):
        v = int.from_bytes(t[i:i + 8], 'little'); i += 8; L = t[i]; i += 1; outs.append((v, t[i:i + L])); i += L
    return int.from_bytes(t[:4], 'little'), outpoint, seq, outs, int.from_bytes(t[i:i + 4], 'little')


def recovery(b):
    rec_ = state()['reserves'].get(b.get('reserve', b.get('C')))
    if not rec_:
        return 403, {'error': 'unknown reserve'}
    ver, outpoint, seq, outs, lt = parse_tx(b['tx_hex'])
    val = int(b['prevout_value'])
    height = rpc('getblockcount')
    if len(outs) != 1 or outs[0][1].hex() != rec_['recovery_spk'] or outs[0][0] != val:
        return 403, {'error': 'a recovery claim pays all of the coin to the committed recovery script, nothing else'}
    if lt < height + RECOVERY_DELAY or lt >= 500_000_000 or seq == 0xffffffff:
        return 403, {'error': f'the claim must be timelocked to height >= {height + RECOVERY_DELAY}'}
    m = bip341_sighash(val, bytes.fromhex('5120') + xb(signer.X), outs, version=ver, lock_time=lt, outpoint=outpoint, sequence=seq)
    return 200, {'sig': bip340_sign(COSIGNER_SECRET, m).hex(), 'locktime': lt}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(body))); self.end_headers(); self.wfile.write(body)

    def record(self, body):
        with lock, open(RECV, 'a') as f:
            f.write(json.dumps({'at': time.time(), 'method': self.command, 'path': self.path, 'body_hex': body.hex()}) + '\n')

    def do_GET(self):
        self.record(b'')
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == '/v1/reserve/info':
            r = state()['reserves'].get(q.get('reserve', q.get('C', ['']))[0])
            return self.reply(200 if r else 404, {'S': r['S'], 'cmr': r['cmr'], 'X': xb(signer.X).hex(), 'now': now()} if r else {'error': 'unknown reserve'})
        self.reply(404, {'error': 'no route'})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('content-length', 0)))
        self.record(body)
        try:
            b = json.loads(body or b'{}')
            if self.path == '/v1/reserve/register':
                return self.reply(200, register(b))
            if self.path == '/v1/reserve/commit':
                with lock: return self.reply(*commit(b))
            if self.path == '/v1/reserve/sign':
                return self.reply(*sign(b))
            if self.path == '/v1/reserve/cancel':
                with lock:
                    if open_sessions.pop(b.get('session', ''), None): signer.sessions.pop(b['session'], None)
                return self.reply(200, {'cancelled': True})
            if self.path == '/v1/reserve/recovery':
                return self.reply(*recovery(b))
            if self.path == '/dev/clock' and DEV_CLOCK:
                with lock:
                    st = state(); st['clock_offset'] += int(b['advance']); jsave(STATE, st)
                return self.reply(200, {'now': now()})
            self.reply(404, {'error': 'no route'})
        except Exception as e:  # noqa: BLE001
            import traceback; traceback.print_exc()
            self.reply(500, {'error': f'{type(e).__name__}: {e}'})


if __name__ == '__main__':
    srv = ThreadingHTTPServer(('127.0.0.1', COSIGNER_PORT), H)
    log(f'listening on {COSIGNER_PORT}; X={xb(signer.X).hex()}; dev clock {DEV_CLOCK}')
    srv.serve_forever()
