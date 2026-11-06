"""Unlinkability, with a control. Eight seeded level-2 sessions (no proving): the co-signer keeps (R, c, s) of
each, the user publishes the eight signatures. Two co-signer strategies try to match them:

  naive    "R'x = Rx" or "c = e"   — the obvious link if the user did NOT blind
  algebra  blind.linkable(): is every (session, signature) pairing explained by some (alpha, beta)?

The control runs the same with alpha = beta = 0 (no blinding): the naive linker matches every session, which
shows it is a real distinguisher. With blinding it matches none. blind.linkable() returns "unlinkable" in
BOTH runs: every pairing of valid signatures is algebraically consistent, blinded or not, so it is a
necessary condition, not evidence of blindness on its own (what makes blinding work is that alpha and beta are
uniform, so every pairing is equally likely).
"""
from zkt.common import DetRng, result
import blind
from blind import G, N, add, mul, xb, challenge, linkable
from zkt import l2model as M
from security.ros import seeded, isolated

K = 8


def sessions(blinded, label):
    seeded(DetRng(b'unlink/cosigner/' + label))
    co = M.cosigner()
    rng = DetRng(b'unlink/user/' + label)
    view, sigs, ms, i = [], [], [], 0
    while len(view) < K:
        R = co.commit(i)
        m = M.message(1_000 + i, M.S.APPS['payroll']['key'])
        if blinded:
            a, b, Rp, c = M.blind_for(R, m, rng)
        else:
            if R[1] % 2:                      # unblinded BIP340 needs an even R; skip that nonce
                co.sessions.pop(i); i += 1; continue
            a, b, Rp = 0, 0, R
            c = challenge(xb(R), xb(co.X), m)
        s = co.sign(i, c, approve=lambda c: True)
        view.append((R, c, s))
        sigs.append(xb(Rp) + ((s + a) % N).to_bytes(32, 'big'))
        ms.append(m)
        i += 1
    return co, view, sigs, ms


def naive_links(co, view, sigs, ms):
    n = 0
    for (R, c, s), sig, m in zip(view, sigs, ms):
        if sig[:32] == xb(R) or c == challenge(sig[:32], xb(co.X), m):
            n += 1
    return n


def sec_unlinkable_with_control():
    co_b, vb, sb, mb = sessions(True, b'blinded')
    co_u, vu, su, mu = sessions(False, b'unblinded')
    out = {
        'blinded': {'naive_links': naive_links(co_b, vb, sb, mb), 'linkable()': linkable(co_b, vb, sb, mb)},
        'control_unblinded': {'naive_links': naive_links(co_u, vu, su, mu), 'linkable()': linkable(co_u, vu, su, mu)},
        'all_signatures_verify': all(blind.bip340_verify(xb(co_b.X), m, s) for m, s in zip(mb, sb))
                                 and all(blind.bip340_verify(xb(co_u.X), m, s) for m, s in zip(mu, su)),
    }
    ok = (out['blinded']['naive_links'] == 0 and out['control_unblinded']['naive_links'] == K
          and out['all_signatures_verify'] and not out['blinded']['linkable()'])
    return result('sec_unlinkable_with_control', 2, 'security',
                  f'{K} sessions: the naive linker matches all {K} unblinded sessions (control) and none of the blinded ones',
                  ok, accepted=None, error='', **out,
                  finding=('blind.linkable() also reports "unlinkable" for the UNBLINDED control (every pairing of valid '
                           'signatures is algebraically consistent), so l2_unlinkable on its own does not show blindness; '
                           'this test adds the control.') if not out['control_unblinded']['linkable()'] else None)


TESTS = {'sec_unlinkable_with_control': isolated(sec_unlinkable_with_control)}
