#!/usr/bin/env bash
# m2m3/bp.sh: $BLINDPAY (integration-mint/blindpay.sh) with our nix shell's marker dropped, so it enters its own.
exec env -u ZK_IN_NIX "${BLINDPAY:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/blindpay.sh}" "$@"
