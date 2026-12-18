#!/usr/bin/env python3
"""The Raspberry Pi camera sensor on each CSI port, as config.txt names it.

Compute modules don't auto-detect cameras, so config.txt loads each port's sensor
driver with a dtoverlay line: `dtoverlay=<sensor>,cam0` for CAM0 and
`dtoverlay=<sensor>` for CAM1, which is the overlays' default port. The firmware
applies them at boot, so a change takes a reboot.

system-manager imports this to read the current choice. Writing config.txt takes
root, so it runs this file as `camera_overlays.py set <cam0>_<cam1>` through
ark-camera-overlays@.service, which the service user may start through polkit.
Standard library only: the unit runs it with the system python.
"""

import os
import re
import sys
import tempfile

SENSORS = {
    "imx708": "Camera Module 3 (IMX708)",
    "imx219": "Camera Module 2 (IMX219)",
    "imx477": "HQ Camera (IMX477)",
    "ov5647": "Camera Module 1 (OV5647)",
    "imx296": "Global Shutter Camera (IMX296)",
}
PORTS = ("cam0", "cam1")
# A request may also leave a port as it is, which is how a hand-written line the
# selector doesn't offer (custom parameters, another sensor) survives a change to
# the other port.
NONE = "none"
KEEP = "keep"
CHOICES = (NONE, KEEP, *SENSORS)

CONFIG_PATHS = ("/boot/firmware/config.txt", "/boot/config.txt")
REBOOT_MARKER = "/run/ark-os/reboot-required"

_DTOVERLAY = re.compile(r"^\s*dtoverlay\s*=\s*([^\s#]+)")
# Any CSI sensor overlay, offered or not, so a port is never given a second one.
_SENSOR_OVERLAY = re.compile(r"^(imx\d+|ov\d+|arducam)[\w-]*$")
_SECTION = re.compile(r"^\s*\[([^\]]*)\]")


def config_path() -> str | None:
    override = os.environ.get("ARK_OS_BOOT_CONFIG")
    if override:
        return override if os.path.isfile(override) else None
    for path in CONFIG_PATHS:
        if os.path.isfile(path):
            return path
    return None


def _camera_line(line: str) -> tuple[str, str, bool] | None:
    """(port, sensor, offered) for a camera overlay line, else None. `offered` is
    False when the selector can't reproduce the line: a sensor it doesn't list, or
    parameters beyond the port."""
    match = _DTOVERLAY.match(line)
    if not match:
        return None
    name, *params = match.group(1).split(",")
    if not _SENSOR_OVERLAY.match(name):
        return None
    port = "cam0" if "cam0" in params else "cam1"
    offered = name in SENSORS and all(p in PORTS for p in params)
    return port, name, offered


def read(text: str) -> dict[str, dict[str, str]]:
    """Each port's sensor: an id from SENSORS, NONE, or "custom" with the line."""
    found: dict[str, list[tuple[str, bool, str]]] = {port: [] for port in PORTS}
    for line in text.splitlines():
        parsed = _camera_line(line)
        if parsed:
            port, name, offered = parsed
            found[port].append((name, offered, line.strip()))
    result = {}
    for port in PORTS:
        lines = found[port]
        if not lines:
            result[port] = {"sensor": NONE, "line": ""}
        elif len(lines) == 1 and lines[0][1]:
            result[port] = {"sensor": lines[0][0], "line": lines[0][2]}
        else:
            result[port] = {"sensor": "custom", "line": "; ".join(entry[2] for entry in lines)}
    return result


def _insert_at(lines: list[str]) -> int:
    """Where a port's first camera line goes: after the other port's camera line
    if there is one, so the two stay together, else at the end of the last [all]
    section. Appending at the end of the file would put it in whatever section
    comes last, such as [cm5]."""
    camera = [i for i, line in enumerate(lines) if _camera_line(line)]
    if camera:
        return camera[-1] + 1
    last_all = None
    for i, line in enumerate(lines):
        section = _SECTION.match(line)
        if section and section.group(1).strip().lower() == "all":
            last_all = i
    if last_all is None:
        return -1
    end = len(lines)
    for i in range(last_all + 1, len(lines)):
        if _SECTION.match(lines[i]):
            end = i
            break
    while end > last_all + 1 and not lines[end - 1].strip():
        end -= 1
    return end


def apply(text: str, cam0: str, cam1: str) -> str:
    """config.txt with each port's camera lines replaced by the choice, every
    other line untouched. A port given KEEP is left as it is."""
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    for port, choice in (("cam0", cam0), ("cam1", cam1)):
        if choice == KEEP:
            continue
        wanted = "" if choice == NONE else f"dtoverlay={choice}{',cam0' if port == 'cam0' else ''}{newline}"
        ours = [i for i, line in enumerate(lines) if (parsed := _camera_line(line)) and parsed[0] == port]
        if ours:
            first = ours[0]
            for i in reversed(ours[1:]):
                del lines[i]
            if wanted:
                lines[first] = wanted
            else:
                del lines[first]
        elif wanted:
            at = _insert_at(lines)
            if at < 0:
                if lines and not lines[-1].endswith(("\n", "\r")):
                    lines[-1] += newline
                lines += [newline, f"[all]{newline}", wanted]
            else:
                if at > 0 and not lines[at - 1].endswith(("\n", "\r")):
                    lines[at - 1] += newline
                lines.insert(at, wanted)
    return "".join(lines)


def _write(path: str, text: str) -> None:
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".config.txt.", dir=directory)
    try:
        with os.fdopen(fd, "w", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def set_ports(instance: str) -> int:
    choices = instance.split("_")
    if len(choices) != 2 or any(choice not in CHOICES for choice in choices):
        print(f"invalid camera choice {instance!r}: want <cam0>_<cam1>, each one of {', '.join(CHOICES)}",
              file=sys.stderr)
        return 2
    path = config_path()
    if not path:
        print("no config.txt: not a Raspberry Pi", file=sys.stderr)
        return 1
    with open(path, newline="") as fh:
        before = fh.read()
    after = apply(before, choices[0], choices[1])
    if after == before:
        print(f"{path} already has cam0={choices[0]} cam1={choices[1]}")
        return 0
    _write(path, after)
    os.makedirs(os.path.dirname(REBOOT_MARKER), exist_ok=True)
    with open(REBOOT_MARKER, "w"):
        pass
    print(f"{path}: cam0={choices[0]} cam1={choices[1]}; takes effect at the next boot")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "set":
        return set_ports(argv[2])
    if len(argv) == 2 and argv[1] == "show":
        path = config_path()
        if not path:
            print("no config.txt", file=sys.stderr)
            return 1
        with open(path) as fh:
            for port, value in read(fh.read()).items():
                print(port, value["sensor"], value["line"])
        return 0
    print("usage: camera_overlays.py set <cam0>_<cam1> | show", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
