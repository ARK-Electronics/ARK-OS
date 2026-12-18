#!/usr/bin/env python3
"""A null-modem cable between two pseudo-terminals: `pty_pair.py HOST_LINK SIM_LINK`.

A copy of ark32-configurator's scripts/sitl/pty-pair.py, so the harness image needs
nothing from that repo but its device archive. Here it stands in for the flight
controller's USB port: HOST_LINK is named like its /dev/serial/by-id entry.

`ark32-cli --sim emulate --tty SIM_LINK` plays the flight controller on one end and
`ark32-cli serve --device HOST_LINK` opens the other, so the bridge reaches the
simulator through node-serialport exactly as it reaches a real USB port. What socat
does, without needing socat: the helper keeps each slave open itself, so either
side can close and reopen its end, as the bridge does for every client, without
the other end seeing EOF.
"""

import os
import select
import sys
import tty


def open_end(link):
    master, slave = os.openpty()
    tty.setraw(slave)
    os.makedirs(os.path.dirname(link), exist_ok=True)
    if os.path.lexists(link):
        os.unlink(link)
    os.symlink(os.ttyname(slave), link)
    return master, slave


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: pty_pair.py HOST_LINK SIM_LINK")
    a_master, _a_slave = open_end(sys.argv[1])
    b_master, _b_slave = open_end(sys.argv[2])
    peer = {a_master: b_master, b_master: a_master}
    print(f"{sys.argv[1]} <-> {sys.argv[2]}", flush=True)
    try:
        while True:
            ready, _, _ = select.select(list(peer), [], [])
            for fd in ready:
                data = os.read(fd, 4096)
                if data:
                    os.write(peer[fd], data)
    finally:
        for link in sys.argv[1:]:
            if os.path.islink(link):
                os.unlink(link)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
