#!/usr/bin/env bash
# integration-mint/blindpay.sh: the reserve melt/sweep API (BLINDPAY.md). Enters ~/simplicityos-zk's nix shell itself.
IM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$IM/.." && exec nix develop -c env ZK_IN_NIX=1 python3 "$IM/blindpay.py" "$@"; }
exec python3 "$IM/blindpay.py" "$@"
