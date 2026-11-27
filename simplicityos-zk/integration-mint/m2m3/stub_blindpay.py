#!/usr/bin/env python3
"""stub_blindpay: a stand-in for M1's BLINDPAY entry point, same verbs as the processor's $BLINDPAY adapter,
so the CDK side can be exercised before the real blind route is published. NOT the ZK reserve: no Ark, no proof,
no co-signer. It models the reserve rules (level2-reserve/README.md) on a fake ledger in $STUB_DIR.

  same verbs and JSON as BLINDPAY.md: address | receive --amount --quote | pay --path --amount --dest --quote --liab
  stub_blindpay.py send <address> <amount>            (the payer side: what alice's pay.sh calls)
  stub_blindpay.py balance <name>
Melts need the quote key: $STUB_Q_KEY must name the processor's key file (a drain without it is refused).
"""
import hashlib
import json
import os
import sys
import time

D = os.environ["STUB_DIR"]
os.makedirs(D, exist_ok=True)
LED = os.path.join(D, "ledger.json")
MELT_CAP, VEL_CAP, WINDOW, MIN_OUT = 200_000, 300_000, 3600, 330
SLOW = float(os.environ.get("STUB_PROVE_SECS", "3"))


def load():
    try:
        return json.load(open(LED))
    except FileNotFoundError:
        return {"bal": 0, "melted": 0, "wstart": 0, "wallets": {}, "pending": {}}


def save(s):
    json.dump(s, open(LED + ".tmp", "w"), indent=1)
    os.replace(LED + ".tmp", LED)


def out(o, rc=0):
    print(json.dumps(o), flush=True)
    sys.exit(rc)


ADDR = "stubreserve1"
cmd = sys.argv[1]
kw = {sys.argv[i][2:]: sys.argv[i + 1] for i in range(2, len(sys.argv) - 1) if sys.argv[i].startswith("--")}
if cmd == "address":
    out({"address": ADDR})
elif cmd == "receive":
    q, amt, addr = kw["quote"], int(kw["amount"]), ADDR
    for _ in range(900):
        s = load()
        if addr in s["pending"]:
            got = s["pending"].pop(addr)
            s["bal"] += got
            save(s)
            out({"status": "received", "amount_sat": got, "outpoint": hashlib.sha256(q.encode()).hexdigest() + ":0", "quote": q})
        time.sleep(1)
    out({"error": "timeout"}, 1)
elif cmd == "send":
    addr, amt = sys.argv[2], int(sys.argv[3])
    s = load()
    s["pending"][addr] = amt
    save(s)
    out({"sent_sat": amt})
elif cmd == "balance":
    s = load()
    out({"spendable_sat": s["bal"] if sys.argv[2] == "reserve" else s["wallets"].get(sys.argv[2], 0)})
elif cmd == "pay":
    path, x, dest, q, liab = kw["path"], int(kw["amount"]), kw["dest"], kw["quote"], int(kw["liab"])
    time.sleep(SLOW)
    s = load()
    now = int(time.time())
    melted, wstart = (0, now) if now >= s["wstart"] + WINDOW else (s["melted"], s["wstart"])
    keyf = os.environ.get("STUB_Q_KEY")
    if not (keyf and os.path.exists(keyf)):
        out({"status": "refused", "stage": "no-proof", "reason": "program refused: no quote/operator signature over (path, x, dest)"}, 3)
    if path == "melt" and x > MELT_CAP:
        out({"status": "refused", "stage": "no-proof", "reason": f"program refused: no proof possible (melt {x} > cap {MELT_CAP})"}, 3)
    if path == "sweep" and dest != "ColdVault":
        out({"status": "refused", "stage": "no-proof", "reason": "program refused: no proof possible (sweep not to the vault)"}, 3)
    if melted + x > VEL_CAP:
        out({"status": "refused", "stage": "no-proof", "reason": f"program refused: no proof possible (window {melted + x} > {VEL_CAP})"}, 3)
    if s["bal"] - x < liab or x < MIN_OUT:
        out({"status": "refused", "stage": "no-proof", "reason": f"program refused: no proof possible (reserve {s['bal'] - x} < liabilities {liab})"}, 3)
    s["bal"] -= x
    s["melted"], s["wstart"] = melted + x, wstart
    s["wallets"][dest] = s["wallets"].get(dest, 0) + x
    save(s)
    out({"status": "paid", "quote": q, "amount_sat": x, "txid": hashlib.sha256(f"{q}{x}{dest}{now}".encode()).hexdigest()})
else:
    out({"error": f"unknown {cmd}"}, 2)
