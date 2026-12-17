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
DETAILS="$(curl -sf --max-time 2 http://127.0.0.1:3003/details)"
if echo "$DETAILS" | grep -q '"armed":true'; then
    echo "the vehicle is armed; disarm it before configuring ESCs" >&2
    exit 1
fi

# A firmware flash stops the router and starts it again when it ends. Masked by
# a claim in between, the router stays stopped after both are done.
if echo "$DETAILS" | grep -q '"flashing":true'; then
    echo "a firmware flash is running; connect again once it finishes" >&2
    exit 1
fi

# A router waiting to restart counts as running: it is `activating` while the
# flight controller reboots and its port is gone, which is how a PX4 session ends.
# A claim still in effect means the last run was killed before its release, so
# the router is stopped by that claim and what it recorded still stands.
if [ ! -e "$STATE_DIR/claimed" ]; then
    case "$(systemctl is-active "$ROUTER")" in
        active|activating|reloading) touch "$STATE_DIR/router-was-active" ;;
        *) rm -f "$STATE_DIR/router-was-active" ;;
    esac
fi

if ! systemctl stop "$ROUTER"; then
    echo "could not stop $ROUTER, which holds the flight controller's port" >&2
    exit 1
fi
systemctl mask --runtime --quiet "$ROUTER" \
    || echo "warning: could not mask $ROUTER for the session" >&2

# autopilot-manager refuses a firmware flash while this exists.
touch "$STATE_DIR/claimed"
