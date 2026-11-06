# integration-frost/lib/runlock.sh: one integration run at a time (they share the stack, the zk-off co-signer's
# view dump and the prune server). A lock left by a dead run is broken.
_RL=$INT/build/run.lock
until mkdir "$_RL" 2>/dev/null; do
	p=$(cat "$_RL/pid" 2>/dev/null); if [[ -n "$p" ]] && ! kill -0 "$p" 2>/dev/null; then rm -rf "$_RL"; continue; fi
	echo "[runlock] another integration run (pid ${p:-?}) is active; waiting" >&2; sleep 10
done
echo $$ > "$_RL/pid"
trap 'rm -rf "$_RL"' EXIT
