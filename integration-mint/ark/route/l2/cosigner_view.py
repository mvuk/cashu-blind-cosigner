#!/usr/bin/env python3
"""Co-signer side, public math only (copy of integration/l2/cosigner_view.py + the reserve stages of
integration-mint/ark/CIRCUITS.md): from the coin record and (c, R_S1, R_S2, Com) build the blind view the engine
judges. Run by the overlaid demo-cosigner's blind route (ZK_BLIND_VIEW_HELPER). No secrets in or out.
    cosigner_view.py '{"U","S","A","exit_delta","expiry","stage","c","R_S1","R_S2","com","sigma","reserve"?}'
    -> {"tx", "outputs_hash", "b_S", "Qx"}
Reserve stages (the "reserve" object is written by the OS core from its own record and clock, never the client's):
  own-reserve   257 bytes <c><Rx><Ry><Com><Cx><lamS><0^32><MARK2><sigma>
  vtxo-reserve  394 bytes <c><Rx><Ry><Com><Qx><lamS><lamA><Kreq><S_old><S_new><Lc><Ac><now u64be><path><sigma>
  cp-reserve    291 bytes <c><Rx><Ry><Com><Qx><lamS><lamA><Kres><Ac><vout><path><sigma>   Kres = Coin(..,'vtxo').Qx"""
import hashlib, json, os, sys
ZK = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
sys.path.insert(0, os.path.join(ZK, 'integration', 'l2'))
from blindlib import Coin, OwnCoin, blind_view, blind_view_own, lift33, blind_noncecoef, add, mul  # noqa: E402
from blind import xb, sha  # noqa: E402

OWN_MARK2 = hashlib.sha256(b'simplicityos-zk/blind/ownership/v2').digest()


def f32(v): return v.to_bytes(32, 'big')


def view_tx(data: bytes) -> dict:
    spk = bytes([0x6a, 0x4d]) + len(data).to_bytes(2, 'little') + data
    vh = sha(sha((0).to_bytes(8, 'big')) + sha(sha(spk)))
    t = (2).to_bytes(4, 'little') + b'\x01' + bytes(32) + (0xffffffff).to_bytes(4, 'little') + b'\x00' + (0).to_bytes(4, 'little')
    t += b'\x01' + (0).to_bytes(8, 'little') + b'\xfd' + len(spk).to_bytes(2, 'little') + spk + (0).to_bytes(4, 'little')
    return {'tx': t.hex(), 'outputs': [[0, spk.hex()]], 'outputs_hash': vh.hex()}


def reserve_view(q, c, Rs, com, U, S, A, sigma) -> tuple:
    st, r = q['stage'], q.get('reserve') or {}
    if st == 'own-reserve':
        coin = OwnCoin(U, S)
        data = f32(c) + xb(Rs) + f32(Rs[1]) + f32(com) + coin.Qx + f32(coin.lam['S']) + bytes(32) + OWN_MARK2 + bytes([sigma])
        assert len(data) == 257
        return view_tx(data), coin
    ed, ex = int(q['exit_delta']), int(q['expiry'])
    if st == 'vtxo-reserve':
        coin = Coin(U, S, A, ed, ex, 'vtxo')
        data = (f32(c) + xb(Rs) + f32(Rs[1]) + f32(com) + coin.Qx + f32(coin.lam['S']) + f32(coin.lam['A']) + coin.kreq
                + bytes.fromhex(r['S_old']) + bytes.fromhex(r['S_new']) + bytes.fromhex(r['Lc']) + bytes.fromhex(r['Ac'])
                + int(r['now']).to_bytes(8, 'big') + bytes([int(r['path']), sigma]))
        assert len(data) == 394
        return view_tx(data), coin
    if st == 'cp-reserve':
        coin = Coin(U, S, A, ed, ex, 'checkpoint')
        kres = Coin(U, S, A, ed, ex, 'vtxo').Qx              # the reserve's own VTXO output key (change policy = C)
        data = (f32(c) + xb(Rs) + f32(Rs[1]) + f32(com) + coin.Qx + f32(coin.lam['S']) + f32(coin.lam['A']) + kres
                + bytes.fromhex(r['Ac']) + bytes([int(r['output']), int(r['path']), sigma]))
        assert len(data) == 291
        return view_tx(data), coin
    raise SystemExit(f'unknown reserve stage {st}')


if __name__ == '__main__':
    q = json.loads(sys.argv[1])
    U, S, A = (lift33(bytes.fromhex(q[k])) for k in ('U', 'S', 'A'))
    R1, R2 = lift33(bytes.fromhex(q['R_S1'])), lift33(bytes.fromhex(q['R_S2']))
    com = int(q['com'], 16)
    bS = blind_noncecoef(R1, R2, com)
    Rs = add(R1, mul(bS, R2))
    c, sigma = int(q['c'], 16), int(q['sigma'])
    if q['stage'] in ('own-reserve', 'vtxo-reserve', 'cp-reserve'):
        v, coin = reserve_view(q, c, Rs, com, U, S, A, sigma)
    else:
        coin = OwnCoin(U, S) if q['stage'] == 'ownership' else Coin(U, S, A, int(q['exit_delta']), int(q['expiry']), q['stage'])
        v = (blind_view_own if q['stage'] == 'ownership' else blind_view)(c, Rs, com, coin, sigma)
    print(json.dumps({'tx': v['tx'], 'outputs_hash': v['outputs_hash'], 'b_S': '%064x' % bS, 'Qx': coin.Qx.hex()}))
