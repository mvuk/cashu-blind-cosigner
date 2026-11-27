# integration-frost/lib/frost.sh: panel helpers for the run scripts (after lib/common.sh).
#   pmark                      -> a mark of every member's log + views
#   psince MARK [VH]           -> lib/panel.py since (per-member decisions and engine verdicts)
#   members_refused JSON IDS   -> true iff each listed member ran its verifier and refused every view
#   members_accepted JSON IDS  -> true iff each listed member's engine accepted and it approved a commit
pmark() { python3 "$INT/lib/panel.py" mark "$CELL_RUN" "$ZK_VIEW_DUMP" "$PANEL_N"; }
psince() { python3 "$INT/lib/panel.py" since "$CELL_RUN" "$ZK_VIEW_DUMP" "$PANEL_N" "$1" ${2:+--expect-vh $2}; }
members_refused() { python3 - "$1" "$2" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); ids = sys.argv[2].split(',')
sys.exit(0 if all(d[f"member-{i}"]["ran_verifier"] and d[f"member-{i}"]["refused_all"] and d[f"member-{i}"]["commits_approved"] == 0 for i in ids) else 1)
PY
}
members_accepted() { python3 - "$1" "$2" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); ids = sys.argv[2].split(',')
sys.exit(0 if all(d[f"member-{i}"]["accepted_any"] and d[f"member-{i}"]["commits_approved"] > 0 for i in ids) else 1)
PY
}
silent_members() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(k.split("-")[1] for k,v in d.items() if not v["decisions"] and not v["views"]))' "$1"; }
# replay_unasked NAME MARK ENVELOPE CMR: the members the coordinator did not ask judge the same view on their own
# engine; a step NAME that passes iff each of them refuses (and they are the rest of the panel).
replay_unasked() { local asked first targets="" i
	asked=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(k.split("-")[1] for k,v in d.items() if v["ran_verifier"]))' "$PANEL")
	first=${asked%%,*}
	for ((i = 1; i <= PANEL_N; i++)); do [[ ",$asked," == *",$i,"* ]] || targets+=" $i=http://127.0.0.1:$(cellget "$CELL" "members.$(( i - 1 ))")"; done
	[[ -z "$targets" ]] && { step "$1" accept accept "every member was asked"; return; }
	local r; r=$(python3 "$INT/lib/replay.py" "$ZK_VIEW_DUMP" "$2" "$first" "$ENGINE_ZK" "$4" "$3" $targets)
	fact "replay_$1" "$r"
	python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d and all(v.get("verdict") in ("refuse","error","malformed") and v.get("engine_called") for v in d.values()) else 1)' "$r" \
		&& step "$1" accept accept "asked $asked refused; not asked:$targets -> $(python3 -c 'import json,sys; print({k: v["verdict"] for k,v in json.loads(sys.argv[1]).items()})' "$r")" \
		|| step "$1" accept refuse "$r"; }
