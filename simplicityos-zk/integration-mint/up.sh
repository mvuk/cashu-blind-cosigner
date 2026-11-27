#!/usr/bin/env bash
# integration-mint/up.sh: regtest bitcoind (19800/19801; zero-fee relay: the reserve's txs pay no fee), the prune
# server with the reserve verifier (19820), the reserve co-signer daemon (19810). Prints PASS/FAIL.
set -uo pipefail
IM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$IM/.." && exec nix develop -c env ZK_IN_NIX=1 bash "$IM/up.sh" "$@"; }
. "$IM/env.sh"
if ! BCLI getblockcount >/dev/null 2>&1; then
	"$BITCOIND" -regtest -datadir="$BTC_DIR" -server=1 -listen=1 -bind=127.0.0.1:19801 -rpcport=19800 -rpcbind=127.0.0.1 \
		-rpcallowip=127.0.0.1 -rpcuser=demos -rpcpassword=demos -txindex=1 -fallbackfee=0.0001 -minrelaytxfee=0 -blockmintxfee=0 \
		-pid="$PIDS/bitcoind" -daemon=1 >/dev/null
	for i in $(seq 60); do BCLI getblockcount >/dev/null 2>&1 && break; sleep 0.5; done
fi
for w in miner recovery; do BCLI loadwallet $w >/dev/null 2>&1 || BCLI createwallet $w >/dev/null 2>&1; done
[[ $(BCLI getblockcount) -ge 101 ]] || BCLI generatetoaddress 101 "$(BCLI -rpcwallet=miner getnewaddress '' bech32m)" >/dev/null
# the verifier with the reserve's C pinned (level2-reserve's naming; generated once)
PROG=$(cd "$IM" && python3 -c '
import blindpay as b, common as c, os
C = b.policy_C(c.fe(b"reserve policy salt")); p = c.verifier_program(C)
if not os.path.exists(p): b.run("python3", f"{b.SG}/tools/groth16_snarkjs.py", "program", f"{b.LB}/rs_vk.json", "--values", "1", "--out", p[:-6], env={"GROTH_BINDING_JET": "outputs_hash", "GROTH_PIN_SIBLINGS": "%064x" % C})
print(p)')
ping() { python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",19820),timeout=2); s.sendall(b"ping\n"); print(s.recv(99).decode())' 2>/dev/null; }
if ! ping | grep -q ok; then
	nohup "$PRUNESRV_BIN" 19820 reserve="$PROG" >> "$IM/build/prunesrv.log" 2>&1 & echo $! > "$PIDS/prunesrv"
	for i in $(seq 600); do ping | grep -q ok && break; sleep 1; done
fi
cosigner_up "${COSIGNER_DEV_CLOCK:-0}"
ok=1; BCLI getblockcount >/dev/null || ok=0; ping | grep -q ok || ok=0; curl -s http://127.0.0.1:19810/ >/dev/null || ok=0
[[ $ok == 1 ]] && echo "PASS up: bitcoind 19800 (height $(BCLI getblockcount)), prune server 19820, co-signer 19810" || echo "FAIL up"
