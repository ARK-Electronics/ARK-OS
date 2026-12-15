#!/usr/bin/env bash
# Give the flight controller's USB port back after an ESC configuration session.
#
# Run by `ark32-cli serve` when its claim ends (Disconnect, the grace period after the
# last browser left, or the service stopping), and by the unit's ExecStopPost, so
# a crash gives the port back too. Safe to run with nothing claimed: mavlink-router
# only restarts if fc_port_claim.sh found it running.
set -uo pipefail

STATE_DIR=/run/esc-configurator
ROUTER=mavlink-router

rm -f "$STATE_DIR/claimed"
systemctl unmask --runtime --quiet "$ROUTER" 2>/dev/null || true

if [ -e "$STATE_DIR/router-was-active" ]; then
    rm -f "$STATE_DIR/router-was-active"
    if ! systemctl start "$ROUTER"; then
        echo "could not restart $ROUTER" >&2
        exit 1
    fi
fi
