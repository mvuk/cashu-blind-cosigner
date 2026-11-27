"""Unlinkability, with a control. Eight seeded level-2 sessions (no proving): the co-signer keeps (R, c, s) of
each, the user publishes the eight signatures. The co-signer tries to match them with

  blind.naive_link   "R'x = Rx" or "c = H(R'x, X, m)": the obvious link if the user did NOT blind

The control runs the same with alpha = beta = 0 (no blinding): the linker matches every session, which shows it
is a real distinguisher. With blinding it matches none of the 64 pairings. Alongside, blind.pairing_consistent
(every pairing is explained by SOME alpha, beta) holds in both runs: a necessary condition, not evidence of
blindness on its own. It replaces the old blind.linkable(), which reported only that condition and so said
"unlinkable" for the unblinded control too (the former finding of this test).
"""
from zkt.common import DetRng, result
import blind
from blind import N, xb, challenge, link_matrix, pairing_consistent
from zkt import l2model as M
from security.ros import seeded, isolated

K = 8


def sessions(blinded, label, k=K):
    seeded(DetRng(b'unlink/cosigner/' + label))
    co = M.cosigner()
    rng = DetRng(b'unlink/user/' + label)
    view, sigs, ms, i = [], [], [], 0
    while len(view) < k:
        R = co.commit(i)
        m = M.message(1_000 + i, M.S.APPS['payroll']['key'])
        if blinded:
            a, b, Rp, c = M.blind_for(R, m, rng)
        else:
            if R[1] % 2:                      # unblinded BIP340 needs an even R; burn that nonce
                co.abort(i); i += 1; continue
            a, b, Rp = 0, 0, R
            c = challenge(xb(R), xb(co.X), m)
        s = co.sign(i, c, approve=lambda c: True)
        view.append((R, c, s))
        sigs.append(xb(Rp) + ((s + a) % N).to_bytes(32, 'big'))
        ms.append(m)
        i += 1
    return co, view, sigs, ms


def analyse(co, view, sigs, ms):
    mat = link_matrix(co.X, view, sigs, ms)
    return {'diagonal_links': sum(mat[i][i] for i in range(len(view))), 'all_links': sum(map(sum, mat)),
            'every_pairing_consistent': all(pairing_consistent(co.X, v, s, m) for v in view for s, m in zip(sigs, ms))}


def sec_unlinkable_with_control():
    co_b, vb, sb, mb = sessions(True, b'blinded')
    co_u, vu, su, mu = sessions(False, b'unblinded')
    out = {
        'blinded': analyse(co_b, vb, sb, mb),
        'control_unblinded': analyse(co_u, vu, su, mu),
        'all_signatures_verify': all(blind.bip340_verify(xb(co_b.X), m, s) for m, s in zip(mb, sb))
                                 and all(blind.bip340_verify(xb(co_u.X), m, s) for m, s in zip(mu, su)),
    }
    ok = (out['blinded']['all_links'] == 0 and out['control_unblinded']['diagonal_links'] == K
          and out['all_signatures_verify'] and out['blinded']['every_pairing_consistent']
          and out['control_unblinded']['every_pairing_consistent'])
    return result('sec_unlinkable_with_control', 2, 'security',
                  f'{K} sessions: blind.naive_link matches all {K} unblinded sessions (control) and none of the {K * K} blinded '
                  'pairings; every pairing is algebraically consistent in both (necessary, not sufficient)',
                  ok, accepted=None, error='', **out)


TESTS = {'sec_unlinkable_with_control': isolated(sec_unlinkable_with_control)}
