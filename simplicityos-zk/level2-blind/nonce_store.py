#!/usr/bin/env python3
"""The co-signer's own nonce state, one record per co-signer KEY, shared by every protocol that signs with that key
(blind.py's flat blind Schnorr and nested/protocol.py's nested MuSig2 partials).

Rules (the fixes for tests/security: sec_ros_wellformed_queries and sec_nonce_state_persisted):

  one open nonce   at most ONE unfinished session per co-signer key. A second open() while one is open is refused,
                   so the l >= 256 concurrent sessions the ROS attack (BLLOR21) needs never exist. An abandoned
                   session does not block the key forever: after `ttl` seconds its nonce is burned (recorded as
                   used, never signed with) and a new session may open. Burning is safe; signing twice is not.
  commit first     open() takes the user's statement commitment `com` BEFORE the nonce is drawn and returned, and
                   keeps it with the nonce: take() hands it back, so the co-signer checks the proof against the
                   commitment it received first, never one chosen after R was seen.
  single use       take() removes the nonce and records the session as used BEFORE the caller checks the proof:
                   a refused proof burns the nonce, and a second take() (another process, after a restart) is
                   refused.
  co-signer side   the nonce secret lives only here: in memory (path=None, tests), or in a JSON file under the
                   co-signer's own state directory (level2-blind/build/cosigner_state/<Xx>.json), never in a file
                   the user writes or reads. Writes are atomic (tmp + fsync + rename) under an flock, so two
                   co-signer processes on one key see one state.

NOT production storage: no encryption at rest, Python big ints. A real co-signer keeps this in its own DB
(shepherd's co-signer state), with the same three rules.
"""
import fcntl, json, os, time

DEFAULT_TTL = 600.0          # seconds an open nonce may wait for its signing request


class NonceRefused(PermissionError):
    pass


class NonceStore:
    def __init__(self, key_id: str, path=None, ttl=DEFAULT_TTL, clock=time.time):
        self.key_id, self.path, self.ttl, self.clock = key_id, path, ttl, clock
        self._mem = {'key': key_id, 'open': {}, 'used': {}}
        if path:
            os.makedirs(os.path.dirname(path), exist_ok=True)

    @classmethod
    def for_key(cls, xonly_hex: str, state_dir=None, **kw):
        return cls(xonly_hex, os.path.join(state_dir, f'{xonly_hex}.json') if state_dir else None, **kw)

    # ---- storage
    class _Locked:
        def __init__(self, store):
            self.s = store

        def __enter__(self):
            s = self.s
            if s.path:
                self.fd = open(s.path + '.lock', 'a')
                fcntl.flock(self.fd, fcntl.LOCK_EX)
                st = json.load(open(s.path)) if os.path.exists(s.path) else {'key': s.key_id, 'open': {}, 'used': {}}
            else:
                st = s._mem
            if st.get('key') != s.key_id:
                raise NonceRefused('nonce state belongs to another key')
            return st

        def __exit__(self, *a):
            if self.s.path:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
                self.fd.close()

    def _save(self, st):
        if not self.path:
            self._mem = st
            return
        tmp = self.path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(st, f, indent=1)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def _expire(self, st):
        now = self.clock()
        for sid, e in list(st['open'].items()):
            if now - e['t'] > self.ttl:
                st['used'][sid] = {'R': e['R'], 'burned': 'expired unsigned', 't': now}
                del st['open'][sid]

    # ---- the rules
    def open(self, sid, secrets, R_hex: str, com=None):
        """Record a fresh nonce (its secret scalars) for session `sid`, bound to the user's commitment `com`."""
        sid = str(sid)
        with self._Locked(self) as st:
            if sid in st['open'] or sid in st['used']:
                raise NonceRefused('session id reused')
            self._expire(st)
            if st['open']:
                raise NonceRefused('a nonce is already open for this key: one session at a time '
                                   f"(open: {', '.join(st['open'])})")
            st['open'][sid] = {'r': ['%064x' % r for r in secrets], 'R': R_hex,
                               'com': None if com is None else '%064x' % com, 't': self.clock()}
            self._save(st)

    def peek(self, sid):
        """(secrets, com) of an OPEN session, without using it (to build the blind view)."""
        with self._Locked(self) as st:
            e = st['open'].get(str(sid))
            if e is None:
                raise NonceRefused('nonce already used' if str(sid) in st['used'] else 'no open nonce for this session')
            return [int(r, 16) for r in e['r']], (None if e['com'] is None else int(e['com'], 16))

    def take(self, sid):
        """Remove the session's nonce and record it as used, then return (secrets, com). Refused if it is not open
        (never opened, already used, or expired)."""
        sid = str(sid)
        with self._Locked(self) as st:
            self._expire(st)
            e = st['open'].pop(sid, None)
            if e is None:
                raise NonceRefused('nonce already used' if sid in st['used'] else 'no open nonce for this session')
            st['used'][sid] = {'R': e['R'], 't': self.clock()}
            self._save(st)
        return [int(r, 16) for r in e['r']], (None if e['com'] is None else int(e['com'], 16))

    def abort(self, sid):
        """Burn an open nonce without signing (the user gave up)."""
        sid = str(sid)
        with self._Locked(self) as st:
            e = st['open'].pop(sid, None)
            if e is not None:
                st['used'][sid] = {'R': e['R'], 'burned': 'aborted unsigned', 't': self.clock()}
                self._save(st)
            return e is not None

    def open_sessions(self):
        with self._Locked(self) as st:
            return {sid: int(e['r'][0], 16) for sid, e in st['open'].items()}

    def used_sessions(self):
        with self._Locked(self) as st:
            return dict(st['used'])
