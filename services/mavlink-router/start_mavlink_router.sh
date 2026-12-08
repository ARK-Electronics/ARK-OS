#!/bin/bash
# Run mavlink-routerd against the flight controller's serial port.
#
# The FC's USB port disappears whenever the FC resets: the web UI's reset buttons,
# a firmware flash, a power cycle. mavlink-routerd then exits on the dead port.
# This script waits for the FC to come back and starts routerd again itself, so
# those exits do not use up the unit's start limit (5 starts in 60 s, and each
# reset used to cost about two, so three resets inside a minute left the unit
# failed). It exits, for systemd to restart and rate-limit, whenever routerd stops
# and the FC's USB device has not provably gone away: a bad config or a crash.

# Assumes there is a conf file here
export MAVLINK_ROUTERD_CONF_FILE="/etc/ark-os/mavlink-router.conf"

configured_path() {
    grep -E '^Device\s*=' "$MAVLINK_ROUTERD_CONF_FILE" \
      | awk -F'=' '{print $2}' \
      | xargs
}

# An ARK FC's application port. The bootloader's port (a by-id name with _BL_,
# such as usb-ARK_ARK_BL_FMU_v6S.x_0-if00) exists only for a few seconds after a
# reset and does not speak MAVLink, so it must never end up in the config.
scan_for_fc() {
    local port
    for port in /dev/serial/by-id/*ARK*if00*; do
        case "$port" in *_BL_*) continue ;; esac
        if [ -e "$port" ]; then
            echo "$port"
            return
        fi
    done
}

# "<bus>-<devnum>" of the USB device behind a serial port. The kernel gives a
# device a new number each time it enumerates, so a different value means the FC
# went away and came back. Empty when the port is gone or is not USB (a UART).
usb_id() {
    local tty dev
    tty=$(readlink -f "$1" 2>/dev/null) || return 0
    dev="/sys/class/tty/$(basename "$tty")/device/.."
    if [ -r "$dev/busnum" ] && [ -r "$dev/devnum" ]; then
        echo "$(cat "$dev/busnum")-$(cat "$dev/devnum")"
    fi
}

# Wait until the FC's port exists and set DEVICE_PATH. Takes how many seconds to
# wait for the configured port before looking for another ARK device: none at
# service start, and long enough after a reset for the FC to leave its bootloader.
wait_for_fc() {
    local grace="$1" waited=0 announced=0 found
    while :; do
        CONFIGURED_PATH=$(configured_path)

        # 1) If the configured path exists on the filesystem, use it.
        if [ -n "$CONFIGURED_PATH" ] && [ -e "$CONFIGURED_PATH" ]; then
            echo "Using configured device path: $CONFIGURED_PATH"
            DEVICE_PATH="$CONFIGURED_PATH"
            return
        fi

        # 2) Otherwise, fall back to scanning for the ARK serial endpoint, and
        #    update the config so future runs pick up the right path.
        if [ "$waited" -ge "$grace" ]; then
            found=$(scan_for_fc)
            if [ -n "$found" ]; then
                echo "Configured device path '$CONFIGURED_PATH' not found. Updating config to use detected device: $found"
                sed -i "s|^Device\s*=.*|Device = $found|" "$MAVLINK_ROUTERD_CONF_FILE"
                DEVICE_PATH="$found"
                return
            fi
        fi

        if [ "$announced" -eq 0 ]; then
            echo "Waiting for the flight controller: '$CONFIGURED_PATH' not found, and no other ARK device."
            announced=1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

grace=0
while :; do
    wait_for_fc "$grace"
    grace=15
    # Identify the port now, before the startup delay, so an FC that resets
    # during the delay also counts as gone.
    id=$(usb_id "$DEVICE_PATH")

    # Enable mavlink USB stream first
    /usr/lib/ark-os/venv/bin/python3 /usr/lib/ark-os/scripts/vbus_enable.py

    sleep 3

    /usr/lib/ark-os/bin/mavlink-routerd
    rc=$?

    # Wait again only on proof that the FC left: its USB device is gone or has
    # enumerated again. A UART, a port that could not be identified, or the same
    # device still attached means routerd failed on its own.
    sleep 1
    if [ -n "$id" ] && [ "$(usb_id "$DEVICE_PATH")" != "$id" ]; then
        echo "Flight controller disconnected (mavlink-routerd exited $rc); waiting for it to come back."
        continue
    fi
    echo "mavlink-routerd exited $rc with $DEVICE_PATH still attached."
    exit "$rc"
done
