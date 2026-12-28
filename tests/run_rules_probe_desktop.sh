#!/usr/bin/env bash
# Linda audit: drive Postroom on the live :0 desktop where Linda runs.
set -u
cd -- "$(dirname -- "$0")/.." || exit 1
export DISPLAY=:0.0
export XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
export GTK_A11Y=atspi
unset NO_AT_BRIDGE
log="$HOME/.local/state/linda/nvda.log"
before=$(wc -l < "$log" 2>/dev/null || echo 0)
python3 -m tests.rules_probe
status=$?
echo "--- Linda log lines during probe ---"
tail -n +$((before + 1)) "$log" 2>/dev/null | grep -E "ERROR|WARNING|CRITICAL" | head -20 || true
exit "$status"
