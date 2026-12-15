#!/usr/bin/env bash
# Take the flight controller's USB port for an ESC configuration session.
#
# Run by `ark32-cli serve` (esc-configurator.service) before it opens the port, and only
# when no session holds it already. mavlink-router owns the port the rest of the
# time, so it is stopped, and masked for the session so that nothing (the Services
# page, a firmware flash) starts it on the port underneath the bridge. The mask is
# --runtime, so a reboot clears it whatever happens here.
#
# Anything this prints to stderr reaches the browser as the reason Connect failed.
set -uo pipefail

STATE_DIR=/run/esc-configurator
ROUTER=mavlink-router

# Stopping the router cuts every ground station's link, which an armed vehicle
# must keep. The flight controller refuses ESC passthrough while armed as well.
if curl -sf --max-time 2 http://127.0.0.1:3003/details | grep -q '"armed":true'; then
    echo "the vehicle is armed; disarm it before configuring ESCs" >&2
    exit 1
fi

if systemctl is-active --quiet "$ROUTER"; then
    touch "$STATE_DIR/router-was-active"
else
    rm -f "$STATE_DIR/router-was-active"
fi

if ! systemctl stop "$ROUTER"; then
    echo "could not stop $ROUTER, which holds the flight controller's port" >&2
    exit 1
fi
systemctl mask --runtime --quiet "$ROUTER" \
    || echo "warning: could not mask $ROUTER for the session" >&2

# autopilot-manager refuses a firmware flash while this exists.
touch "$STATE_DIR/claimed"
