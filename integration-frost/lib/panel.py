#!/usr/bin/env python3
"""integration-frost/lib/panel.py: what each FROST panel member did, from its own files.
  panel.py mark CELL_RUN VIEWS_DIR N            print a mark (JSON: per member, line counts of its log + views)
  panel.py since CELL_RUN VIEWS_DIR N MARK_JSON [--expect-vh HEX]
      per member since the mark: commit/sign decisions from member-<i>.jsonl (approved / refused + error), and
      the views its OWN ZK engine judged (VIEWS_DIR/member-<i>/views.jsonl: kind, verdict, cost, ms,
      outputs_hash vs HEX). A member that was down has no lines."""
import hashlib, json, os, sys

def sha(b): return hashlib.sha256(b).digest()

def lines(p):
    try: return open(p).read().splitlines()
    except FileNotFoundError: return []

def outs_of(tx):
    i = 4
    if tx[4] == 0 and tx[5] == 1: i += 2
    def vi():
        nonlocal i
        n = tx[i]; i += 1
        if n < 0xfd: return n
        k = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]; v = int.from_bytes(tx[i:i + k], 'little'); i += k; return v
    for _ in range(vi()):
        i += 36; l = vi(); i += l + 4
    o = []
    for _ in range(vi()):
        v = int.from_bytes(tx[i:i + 8], 'little'); i += 8; l = vi(); o.append((v, tx[i:i + l])); i += l
    return o

def vh(outs): return sha(sha(b''.join(v.to_bytes(8, 'big') for v, _ in outs)) + sha(b''.join(sha(s) for _, s in outs))).hex()

def main():
    cmd, run, views, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    logf = lambda i: os.path.join(run, f"member-{i}.jsonl")
    viewf = lambda i: os.path.join(views, f"member-{i}", "views.jsonl")
    if cmd == "mark":
        print(json.dumps({str(i): [len(lines(logf(i))), len(lines(viewf(i)))] for i in range(1, n + 1)}))
        sys.exit()
    mark = json.loads(sys.argv[5])
    exp = sys.argv[sys.argv.index('--expect-vh') + 1] if '--expect-vh' in sys.argv else None
    out = {}
    for i in range(1, n + 1):
        a, b = mark.get(str(i), [0, 0])
        dec = [json.loads(l) for l in lines(logf(i))[a:]]
        dec = [{"op": d["op"], "approved": d.get("approved"), **({"error": d["error"][:200]} if d.get("error") else {})}
               for d in dec if d.get("op") in ("commit", "sign")]
        vs = []
        for l in lines(viewf(i))[b:]:
            v = json.loads(l)
            o = outs_of(bytes.fromhex(v["tx_hex"]))
            vs.append({"kind": v["kind"], "cmr": v["cmr"][:16], "verdict": v["verdict"], "ms": round(v["ms"], 1),
                       "outputs_hash": vh(o), **({"bound": vh(o) == exp} if exp else {})})
        out[f"member-{i}"] = {"decisions": dec, "views": vs,
            "ran_verifier": len(vs) > 0, "accepted_any": any(x["verdict"].get("accept") for x in vs),
            "refused_all": bool(vs) and not any(x["verdict"].get("accept") for x in vs),
            "commits_approved": sum(1 for d in dec if d["op"] == "commit" and d["approved"]),
            "commits_refused": sum(1 for d in dec if d["op"] == "commit" and not d["approved"])}
    print(json.dumps(out))


if __name__ == '__main__':
    main()
