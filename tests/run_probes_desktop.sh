#!/usr/bin/env bash
# Run every AT-SPI probe on the live :0 desktop (where Linda runs).
set -u
cd -- "$(dirname -- "$0")/.." || exit 1
export DISPLAY=:0.0
export XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
export GTK_A11Y=atspi
unset NO_AT_BRIDGE
result=0
for mod in tests.rules_probe tests.a11y_probe tests.menu_probe tests.completion_probe; do
    echo "=== $mod ==="
    timeout 240 python3 -m "$mod" > "/tmp/probe-$(basename $mod).log" 2>&1
    st=$?
    echo "$mod exit $st"
    grep -E "^FAIL" "/tmp/probe-$(basename $mod).log" | head -10 || true
    if [ "$st" -ne 0 ]; then result=1; fi
done
echo "=== tests.ui_smoke ==="
timeout 240 python3 -m tests.ui_smoke > /tmp/probe-ui_smoke.log 2>&1
st=$?
echo "ui_smoke exit $st"
grep -E "^FAIL" /tmp/probe-ui_smoke.log | head -10 || true
if [ "$st" -ne 0 ]; then result=1; fi
exit "$result"
