# route/lib/prunesrv.sh: copy of integration/lib/prunesrv.sh (route paths, port 19938).
#   prunesrv_up NAME=PROGRAM.simpl ...   (re)start it with these programs, wait until parsed (~2-4 min)
#   prunesrv_down
export PRUNESRV_PORT=${PRUNESRV_PORT:-19738}
PRUNESRV_BIN=$IINT/tools/prunesrv/target/release/prunesrv
PRUNESRV_PID=$ROUTE/build/prunesrv.pid
PRUNESRV_ARGS=$ROUTE/build/prunesrv.args
prunesrv_ping() { python3 - "$PRUNESRV_PORT" <<'PY' 2>/dev/null
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2); s.sendall(b"ping\n"); print(s.recv(100).decode().strip())
PY
}
prunesrv_down() { [[ -f "$PRUNESRV_PID" ]] && kill "$(cat "$PRUNESRV_PID")" 2>/dev/null; rm -f "$PRUNESRV_PID" "$PRUNESRV_ARGS"; return 0; }
prunesrv_up() {
	if [[ -f "$PRUNESRV_PID" ]] && kill -0 "$(cat "$PRUNESRV_PID")" 2>/dev/null && [[ "$(cat "$PRUNESRV_ARGS" 2>/dev/null)" == "$*" ]] && prunesrv_ping | grep -q ok; then return 0; fi
	prunesrv_down
	[[ -x "$PRUNESRV_BIN" ]] || { echo "prunesrv not built (integration/setup.sh)" >&2; return 1; }
	nohup "$PRUNESRV_BIN" "$PRUNESRV_PORT" "$@" >> "$ROUTE/build/prunesrv.log" 2>&1 &
	echo $! > "$PRUNESRV_PID"; echo "$*" > "$PRUNESRV_ARGS"
	echo "[prunesrv] parsing $# program(s) (~2 min each, in parallel)" >&2
	for ((i = 0; i < 600; i++)); do prunesrv_ping | grep -q ok && return 0; kill -0 "$(cat "$PRUNESRV_PID")" 2>/dev/null || break; sleep 1; done
	echo "[prunesrv] did not come up: $(tail -3 "$ROUTE/build/prunesrv.log")" >&2; return 1
}
