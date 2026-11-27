#!/usr/bin/env bash
# scripts/reserve-setup.sh DIR: the mint's reserve wallet (a shepherd program
# wallet) and the cashu-reserve RECUR program under the live co-signer.
# Writes DIR/state/setup.json for the processor. Mirrors the harness's recur_init.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
DIR=$1; mkdir -p "$DIR/state" "$DIR/wallets"
RES=$DIR/wallets/reserve
"$SDEMO" "$RES" create >/dev/null 2>>"$DIR/sdemo.stderr"
info=$("$SDEMO" "$RES" info 2>>"$DIR/sdemo.stderr")
SERVER=$(echo "$info" | python3 -c 'import json,sys; print(json.load(sys.stdin)["server_pubkey"])')
DELTA=$(echo "$info" | python3 -c 'import json,sys; print(json.load(sys.stdin)["exit_delta"])')
# the cold vault: a plain wallet's Ark script; the recovery payout: an L1 address
"$SDEMO" "$DIR/wallets/cold" create >/dev/null 2>>"$DIR/sdemo.stderr"
COLD=$("$SDEMO" "$DIR/wallets/cold" ark-address 2>>"$DIR/sdemo.stderr")
COLD_SPK=$(echo "$COLD" | python3 -c 'import json,sys; print(json.load(sys.stdin)["vtxo_script_hex"])')
PAYOUT=$(hbtc -rpcwallet=demos getnewaddress)
PAYOUT_SPK=$(hbtc -rpcwallet=demos getaddressinfo "$PAYOUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["scriptPubKey"])')
python3 - "$DIR" "$SERVER" "$DELTA" "$COLD_SPK" "$PAYOUT_SPK" "$PAYOUT" <<'PY'
import json, os, subprocess, sys
d, server, delta, cold, payout_spk, payout = sys.argv[1:]
base = {"demo": "cashu-reserve", "root": os.environ["COSIGNER_ROOT"], "server_pubkey": server, "exit_delta": int(delta),
        "dests": {"ColdVault": cold, "l1:treasury": payout_spk}, "params": {},
        "params_hex": "cashu-simplicityos/cashu-reserve/recur".encode().hex()}
out = subprocess.run([os.environ["SRUN"], "emit", "-"], input=json.dumps(dict(base, recur="setup", states=[])),
                     capture_output=True, text=True, check=True)
s = json.loads(out.stdout)
st = f"{d}/state"
ev = f"{st}/ev.sh"
open(ev, "w").write(f'#!/bin/sh\nexec "{os.environ["SRUN"]}" recur-evidence "{st}/spend.json"\n'); os.chmod(ev, 0o755)
prog = {"cosigner": os.environ["COSIGNER_URL"], "engine": os.environ["SIMPLICITY_BTC"], "program_hex": s["cmr"],
        "parameters_hex": s["parameters_hex"], "recovery": {"address": payout}, "claim_witness_hex": s["claim_witness_hex"],
        "mode": "joint", "change_policy": "plain", "evidence": {"cmd": ev}}
json.dump(prog, open(f"{st}/rprog.json", "w"), indent=1)
json.dump({"base": base, "cmr": s["cmr"], "program_file": f"{st}/rprog.json", "spend_file": f"{st}/spend.json",
           "payout": payout, "cold_spk": cold, "admission_bound_milliweight": s["admission_bound_milliweight"]},
          open(f"{st}/setup.json", "w"), indent=1)
print(json.dumps({"cmr": s["cmr"], "program_file": f"{st}/rprog.json"}))
PY
