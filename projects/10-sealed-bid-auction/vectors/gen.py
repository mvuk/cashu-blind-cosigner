#!/usr/bin/env python3
"""Demo vectors for 10.  gen.py board <file> | gen.py <cBids> <outdir>.
8 bidders, uniform deposit D = 100,000 sat; bids below; winner index 5 (bid 81,500)."""
import hashlib, json, sys
def spkh(tag):
    spk = bytes([0x51, 0x20]) + hashlib.sha256(tag.encode()).digest(); return hashlib.sha256(spk).digest()
def limbs(d): x = int.from_bytes(d, 'big'); return [str(x >> 128), str(x & (2**128 - 1))]
def vh(values, spkhs):
    hv = hashlib.sha256(b''.join(v.to_bytes(8, 'big') for v in values)).digest()
    return hashlib.sha256(hv + hashlib.sha256(b''.join(spkhs)).digest()).digest()
N, D = 8, 100000
bids = [40000, 72000, 15000, 81000, 66000, 81500, 50000, 10]
salts = [1000 + 7 * j for j in range(N)]
bidders = [spkh(f'bidder{j}') for j in range(N)]
seller = spkh('seller'); aid = 42
board = {"auctionId": str(aid), "seller": limbs(seller), "bid": [str(b) for b in bids],
         "salt": [str(s) for s in salts], "bidder": [limbs(b) for b in bidders]}
def settle(w, p, pay_to=None, cB=None):
    to = pay_to or bidders[w]
    return board | {"vh": limbs(vh([p, D - p], [seller, to])), "cBids": cB, "w": str(w), "change": str(D - p)}
if __name__ == '__main__':
    if sys.argv[1] == 'board': json.dump(board, open(sys.argv[2], 'w')); sys.exit()
    cB, out = sys.argv[1], sys.argv[2]
    vecs = {"accept": settle(5, 81500, cB=cB),
            "reject_not_max": settle(3, 81000, cB=cB),                 # runner-up claims the lot
            "reject_underpay": settle(5, 81500, cB=cB) | {"vh": limbs(vh([81000, D - 81000], [seller, bidders[5]]))},
            "reject_redirect": settle(5, 81500, pay_to=spkh('stranger'), cB=cB),
            "reject_board": settle(5, 81500, cB=cB) | {"bid": [str(b) for b in bids[:7]] + ["90000"]}}  # a bid swapped after close
    for k, v in vecs.items(): json.dump(v, open(f'{out}/{k}.json', 'w'), indent=1)
