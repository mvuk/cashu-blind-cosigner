#!/usr/bin/env bash
# Dispatch to the engine's own e2e (demos/<id>/{sapling,simplicity}/e2e.sh).
. "$HARNESS/lib.sh"
case "$ENGINE" in
	simplicityos) [[ -f "$DEMO_DIR/simplicity/e2e.sh" ]] && exec bash "$DEMO_DIR/simplicity/e2e.sh"; skip "no SimplicityOS e2e for this demo" ;;
	saplingos) [[ -f "$DEMO_DIR/sapling/e2e.sh" ]] && exec bash "$DEMO_DIR/sapling/e2e.sh"; skip "no SaplingOS e2e for this demo" ;;
	*) skip "one engine per run" ;;
esac
