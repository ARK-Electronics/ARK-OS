#!/usr/bin/env python3
"""ARK-OS System Manager — FastAPI service exposing device system information.

The HTTP contract is the pydantic models below (SystemInfo, HostnameRequest, ...).
get_system_info() CONSTRUCTS a SystemInfo, so the type checker (`mypy`, run from
the CLI or CI) rejects any drift between the producer and the contract before the
service ever runs on a device. FastAPI generates the OpenAPI spec from the same
models (served at /openapi.json, Swagger UI at /docs).
"""

from typing import Any

from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field
import platform
import os
import psutil
import subprocess
import re
import socket
import threading
import atexit
import time
import json
import urllib.request
import uvicorn

import camera_overlays


# ── HTTP contract: the single source of truth ────────────────────────────────

class Hardware(BaseModel):
    model: str
    module: str
    serial_number: str
    l4t: str
    jetpack: str
    type: str | None = None  # device family, when the collector knows it


class Platform(BaseModel):
    distribution: str
    release: str
    kernel: str
    python: str
    architecture: str


class Libraries(BaseModel):
    cuda: str
    opencv: str
    opencv_cuda: bool
    cudnn: str
    tensorrt: str
    vpi: str
    vulkan: str


class Power(BaseModel):
    nvpmodel: str
    jetson_clocks: str | None
    total: float
    temperature: dict[str, float] = Field(default_factory=dict)
    # Optional rail measurements (Modalix INA238); volts / amps when known
    voltage: float | None = None
    current: float | None = None


class Usage(BaseModel):
    total: float
    used: float
    available: float
    percent: float


class DiskVolume(BaseModel):
    """One physical disk on the Memory card.

    The four size fields describe the mounted filesystem when `mountpoint` is
    set, and the raw device capacity when it is empty -- never a mix of the two,
    so used + available always reconciles with total and percent.
    """
    name: str          # short label, e.g. eMMC, NVMe, mmcblk0
    device: str        # /dev/mmcblk0 or /dev/nvme0n1
    mountpoint: str    # e.g. / or empty if not mounted
    total: float       # GiB
    used: float
    available: float
    percent: float
    model: str = ""    # optional drive model string


class Resources(BaseModel):
    memory: Usage
    disk: Usage  # root filesystem (backward compatible)
    disks: list[DiskVolume] = Field(default_factory=list)
    cpu_count: int


class Network(BaseModel):
    hostname: str
    interfaces: dict[str, str] = Field(default_factory=dict)


class SystemInfo(BaseModel):
    device_type: str
    hardware: Hardware
    platform: Platform
    libraries: Libraries
    power: Power
    resources: Resources
    network: Network
    temperature: dict[str, float] = Field(default_factory=dict)
    interfaces: Network  # backward-compat alias for `network`


class HostnameRequest(BaseModel):
    # The acceptable input is enforced by the type itself: a malformed hostname
    # is rejected at the boundary (422) before any handler code runs.
    hostname: str = Field(
        max_length=63,
        pattern=r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
    )


class MessageResponse(BaseModel):
    success: bool
    message: str


class CameraSensor(BaseModel):
    id: str
    name: str


class CameraPort(BaseModel):
    port: str
    # A camera_overlays.SENSORS id, "none", or "custom" for a line the selector
    # doesn't offer, which `line` then holds.
    sensor: str
    line: str


class CameraSettings(BaseModel):
    # "pi" (a sensor per port, in config.txt), "jetson" (one overlay for the
    # carrier, through jetson-io), or "" where neither applies.
    platform: str
    supported: bool
    # Raspberry Pi.
    sensors: list[CameraSensor]
    ports: list[CameraPort]
    # Jetson: what jetson-io offers, and the one the device boots with, which is
    # "" for the carrier's flash-time default. default_overlay names that default
    # when the running device tree shows it, else "".
    overlays: list[str]
    overlay: str
    default_overlay: str
    # The choice changed since boot.
    reboot_required: bool


_CAMERA_CHOICE = rf"^({'|'.join(camera_overlays.CHOICES)})$"


class CameraRequest(BaseModel):
    # Raspberry Pi: each port's sensor. "keep" leaves a port's line as it is.
    cam0: str | None = Field(default=None, pattern=_CAMERA_CHOICE)
    cam1: str | None = Field(default=None, pattern=_CAMERA_CHOICE)
    # Jetson: one of CameraSettings.overlays.
    overlay: str | None = Field(default=None, max_length=200)


app = FastAPI(title="ARK-OS System Manager", version="1.0.0")


# ── System information collectors (loose dicts in, typed model out) ───────────

class SystemInfoCollector:
    """Base class for system information collection"""

    @staticmethod
    def get_common_info() -> dict[str, Any]:
        """Get system information common to all devices"""
        # Sample each source once; virtual_memory()/disk_usage() each shell into
        # the kernel, so calling them per-field was four redundant probes apiece.
        vm = psutil.virtual_memory()
        du = psutil.disk_usage('/')
        info: dict[str, Any] = {
            "hostname": platform.node(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "cpu_count": psutil.cpu_count(),
            "memory": {
                "total": vm.total / (1024**3),  # GB
                "used": vm.used / (1024**3),
                "available": vm.available / (1024**3),
                "percent": vm.percent
            },
            "disk": {
                "total": du.total / (1024**3),
                "used": du.used / (1024**3),
                "available": du.free / (1024**3),
                "percent": du.percent
            },
            "disks": SystemInfoCollector.get_disk_volumes(),
            "network_interfaces": {}
        }

        # Get network interfaces
        for iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET:  # IPv4
                    info["network_interfaces"][iface] = addr.address
                    break

        # Get distribution info
        try:
            with open('/etc/os-release', 'r') as f:
                os_info: dict[str, str] = {}
                for line in f:
                    if '=' in line:
                        key, value = line.strip().split('=', 1)
                        os_info[key] = value.strip('"\'')

                info["distribution"] = os_info.get('PRETTY_NAME', 'Unknown Linux')
                info["release"] = os_info.get('VERSION_ID', 'unknown')
                info["codename"] = os_info.get('VERSION_CODENAME', 'unknown')
        except Exception:
            info["distribution"] = "Unknown Linux"
            info["release"] = "unknown"
            info["codename"] = "unknown"

        return info

    @staticmethod
    def _parent_disk(dev: str) -> str:
        """Whole-disk name behind a device node: /dev/nvme0n1p1 -> nvme0n1.

        sysfs is authoritative -- a partition carries a `partition` attribute and
        lives under its disk's directory, which beats guessing at the p<N>/<N>
        suffix conventions of mmcblk, nvme and sd.
        """
        base = os.path.basename(dev)
        if not os.path.exists(f"/sys/class/block/{base}/partition"):
            return base
        return os.path.basename(os.path.dirname(os.path.realpath(f"/sys/class/block/{base}")))

    @staticmethod
    def _disk_label(disk: str, model: str = "") -> str:
        model = model.strip()
        if disk.startswith("mmcblk"):
            return f"eMMC ({model})" if model else "eMMC"
        if disk.startswith("nvme"):
            return f"NVMe ({model})" if model else "NVMe"
        return model or disk

    @staticmethod
    def _block_devices() -> dict[str, dict[str, Any]]:
        """Whole physical disks from /sys/block: name -> {capacity GiB, model}."""
        gib = 1024.0 ** 3
        disks: dict[str, dict[str, Any]] = {}
        try:
            names = os.listdir("/sys/block")
        except OSError:
            return disks

        for disk in names:
            # Virtual and removable-media nodes; mmcblk0boot0 is the eMMC boot area.
            if disk.startswith(("loop", "ram", "zram", "dm-", "sr", "fd", "md")):
                continue
            if "boot" in disk:
                continue
            try:
                with open(f"/sys/block/{disk}/size") as f:
                    sectors = int(f.read().strip())
            except (OSError, ValueError):
                continue
            capacity = (sectors * 512) / gib
            if capacity < 0.1:
                continue
            model = ""
            for path in (f"/sys/block/{disk}/device/model", f"/sys/block/{disk}/device/name"):
                try:
                    with open(path) as f:
                        model = f.read().strip()
                except OSError:
                    continue
                if model:
                    break
            disks[disk] = {"capacity": capacity, "model": model}
        return disks

    @staticmethod
    def _primary_mounts() -> dict[str, Any]:
        """Parent disk -> the psutil partition whose usage represents it.

        A disk can carry several filesystems; "/" wins, otherwise the
        alphabetically first mountpoint, so the answer does not depend on the
        order the kernel happens to list mounts in.
        """
        pseudo = ("", "tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs")
        try:
            partitions = psutil.disk_partitions(all=False)
        except Exception:
            return {}

        chosen: dict[str, Any] = {}
        for part in sorted(partitions, key=lambda p: p.mountpoint):
            dev = part.device or ""
            if not dev.startswith("/dev/") or "/mapper/" in dev:
                continue
            if (part.fstype or "").lower() in pseudo:
                continue
            parent = SystemInfoCollector._parent_disk(dev)
            if parent.startswith(("loop", "ram", "zram", "dm-")):
                continue
            if parent not in chosen or part.mountpoint == "/":
                chosen[parent] = part
        return chosen

    @staticmethod
    def get_disk_volumes() -> list[dict[str, Any]]:
        """One entry per physical disk, root disk first.

        total/used/available/percent describe the mounted filesystem when
        `mountpoint` is set -- so the three always reconcile with each other --
        and the raw device capacity when nothing on the disk is mounted. The two
        are never mixed: a 64 GB eMMC holding a 60 GB rootfs reports the 60 GB
        the operator can actually fill.
        """
        gib = 1024.0 ** 3
        devices = SystemInfoCollector._block_devices()
        mounts = SystemInfoCollector._primary_mounts()

        volumes: list[dict[str, Any]] = []
        for disk in sorted(set(devices) | set(mounts)):
            model = str(devices.get(disk, {}).get("model", ""))
            part = mounts.get(disk)
            usage = None
            if part is not None:
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                except OSError:
                    usage = None

            entry: dict[str, Any]
            if usage is not None and part is not None:
                entry = {
                    "mountpoint": part.mountpoint,
                    "total": usage.total / gib,
                    "used": usage.used / gib,
                    "available": usage.free / gib,
                    "percent": float(usage.percent),
                }
            else:
                capacity = float(devices.get(disk, {}).get("capacity", 0.0))
                entry = {
                    "mountpoint": "",
                    "total": capacity,
                    "used": 0.0,
                    "available": capacity,
                    "percent": 0.0,
                }
            if entry["total"] <= 0:
                continue
            entry["name"] = SystemInfoCollector._disk_label(disk, model)
            entry["device"] = f"/dev/{disk}"
            entry["model"] = model
            volumes.append(entry)

        volumes.sort(key=lambda v: (0 if v["mountpoint"] == "/" else 1, v["device"]))
        return volumes

    @staticmethod
    def get_temperature_info() -> dict[str, Any]:
        """Try to get CPU temperature from various sources"""
        temp_info: dict[str, Any] = {}

        # Try thermal zone (common on ARM devices)
        try:
            thermal_zones = [f for f in os.listdir('/sys/class/thermal/') if f.startswith('thermal_zone')]
            for zone in thermal_zones:
                temp_file = f'/sys/class/thermal/{zone}/temp'
                if os.path.exists(temp_file):
                    with open(temp_file, 'r') as f:
                        temp = int(f.read().strip()) / 1000.0  # Convert from millidegrees
                        temp_info[zone] = temp
                        if 'cpu' not in temp_info:
                            temp_info['cpu'] = temp  # Use first zone as CPU temp
        except Exception:
            pass

        # Try using psutil sensors (if available)
        try:
            if hasattr(psutil, 'sensors_temperatures'):
                temps = psutil.sensors_temperatures()
                if temps:
                    for name, entries in temps.items():
                        for entry in entries:
                            if 'cpu' in entry.label.lower() or 'core' in entry.label.lower():
                                temp_info['cpu'] = entry.current
                                break
        except Exception:
            pass

        return temp_info


class JtopManager:
    _RECONNECT_COOLDOWN = 10  # seconds

    def __init__(self):
        self._lock = threading.Lock()
        self._jetson = None
        self._available = None  # None=unknown, True/False=determined
        self._last_attempt = 0.0

    def _start_instance(self):
        try:
            from jtop import jtop
            instance = jtop()
            instance.start()
            self._jetson = instance
            self._available = True
            return True
        except (ImportError, ModuleNotFoundError):
            self._available = False
            return False
        except Exception as e:
            print(f"Failed to start jtop: {e}")
            return False

    def get_instance(self):
        if self._available is False:
            return None
        with self._lock:
            if self._available is False:
                return None
            if self._jetson is not None:
                if self._jetson.is_alive():
                    return self._jetson
                print("jtop instance died, attempting reconnect...")
                try:
                    self._jetson.close()
                except Exception:
                    pass
                self._jetson = None
            now = time.monotonic()
            if now - self._last_attempt < self._RECONNECT_COOLDOWN:
                return None
            self._last_attempt = now
            if self._start_instance():
                return self._jetson
            return None

    def shutdown(self):
        with self._lock:
            if self._jetson is not None:
                try:
                    self._jetson.close()
                except Exception:
                    pass
                self._jetson = None


_jtop_manager = JtopManager()
atexit.register(_jtop_manager.shutdown)


class JetsonCollector(SystemInfoCollector):
    """Collector for NVIDIA Jetson devices"""

    @staticmethod
    def is_jetson() -> bool:
        """Check if running on an NVIDIA Jetson (not ARK JAJ + Modalix).

        Note: the carrier product name "Just a Jetson" also contains "jetson";
        require NVIDIA/Tegra identity so Modalix eLxr is not mis-detected.
        """
        if os.path.isfile("/etc/nv_tegra_release"):
            return True
        try:
            with open("/proc/device-tree/compatible", "r") as f:
                compat = f.read().lower()
            if "simaai" in compat or "modalix" in compat:
                return False
            if "nvidia" in compat or "tegra" in compat:
                return True
        except OSError:
            pass
        try:
            with open("/proc/device-tree/model", "r") as f:
                model = f.read().lower()
            if "modalix" in model or "simaai" in model:
                return False
            # Do not match bare "jetson" (carrier product name on Modalix JAJ)
            return "nvidia" in model or "tegra" in model
        except OSError:
            return False

    @staticmethod
    def get_jetson_info() -> dict[str, Any] | None:
        """Get Jetson-specific information using jtop"""
        try:
            jetson = _jtop_manager.get_instance()
            if jetson is None:
                return None

            if not jetson.ok(spin=True):
                return None

            # Collect all temperature data
            temperatures: dict[str, Any] = {}
            if hasattr(jetson, 'temperature') and jetson.temperature:
                for sensor_name, sensor_data in jetson.temperature.items():
                    # Only include online sensors with valid temperatures
                    if isinstance(sensor_data, dict):
                        temp = sensor_data.get('temp', 0)
                        online = sensor_data.get('online', False)
                        # Include if online and temperature is valid (not -256)
                        if online and temp > -100:
                            temperatures[sensor_name] = temp
                    elif isinstance(sensor_data, (int, float)):
                        # Handle case where it might just be a number
                        if sensor_data > -100:
                            temperatures[sensor_name] = sensor_data

            # Collect Jetson-specific data
            data = {
                "hardware": {
                    "type": "jetson",
                    "model": jetson.board.get("hardware", {}).get("Model", "Unknown"),
                    "module": jetson.board.get("hardware", {}).get("Module", "Unknown"),
                    "serial_number": jetson.board.get("hardware", {}).get("Serial Number", "Unknown"),
                    "l4t": jetson.board.get("hardware", {}).get("L4T", "Unknown"),
                    "jetpack": jetson.board.get("hardware", {}).get("Jetpack", "Unknown")
                },
                "libraries": {
                    "cuda": jetson.board.get("libraries", {}).get("CUDA", "Not available"),
                    "opencv": jetson.board.get("libraries", {}).get("OpenCV", "Not available"),
                    "opencv_cuda": jetson.board.get("libraries", {}).get("OpenCV-Cuda", False),
                    "cudnn": jetson.board.get("libraries", {}).get("cuDNN", "Not available"),
                    "tensorrt": jetson.board.get("libraries", {}).get("TensorRT", "Not available"),
                    "vpi": jetson.board.get("libraries", {}).get("VPI", "Not available"),
                    "vulkan": jetson.board.get("libraries", {}).get("Vulkan", "Not available")
                },
                "power": {
                    "nvpmodel": str(jetson.nvpmodel) if jetson.nvpmodel else "Unknown",
                    "jetson_clocks": "Active" if (hasattr(jetson, 'jetson_clocks') and jetson.jetson_clocks) else "Inactive" if hasattr(jetson, 'jetson_clocks') else None,
                    "total": jetson.power.get("tot", {}).get("power", 0) if hasattr(jetson, 'power') else 0,
                    "temperature": temperatures  # Use all collected temperatures
                }
            }

            return data
        except Exception as e:
            print(f"Error collecting Jetson data: {e}")
            return None


class RaspberryPiCollector(SystemInfoCollector):
    """Collector for Raspberry Pi devices"""

    @staticmethod
    def is_raspberry_pi() -> bool:
        """Check if running on a Raspberry Pi"""
        try:
            with open('/proc/device-tree/model', 'r') as f:
                model = f.read().lower()
                return 'raspberry pi' in model
        except:
            return False

    @staticmethod
    def get_pi_info() -> dict[str, Any]:
        """Get Raspberry Pi specific information"""
        info: dict[str, Any] = {}

        # Get Pi model
        try:
            with open('/proc/device-tree/model', 'r') as f:
                info['model'] = f.read().strip('\x00')
        except:
            info['model'] = "Unknown Raspberry Pi"

        # Get serial number
        try:
            with open('/proc/cpuinfo', 'r') as f:
                for line in f:
                    if line.startswith('Serial'):
                        info['serial_number'] = line.split(':')[1].strip()
                        break
        except:
            info['serial_number'] = "Unknown"

        # Get CPU info
        try:
            with open('/proc/cpuinfo', 'r') as f:
                for line in f:
                    if line.startswith('Hardware'):
                        info['hardware'] = line.split(':')[1].strip()
                    elif line.startswith('Revision'):
                        info['revision'] = line.split(':')[1].strip()
        except:
            pass

        # Get GPU memory split
        try:
            result = subprocess.run(['vcgencmd', 'get_mem', 'gpu'],
                                  capture_output=True, text=True, timeout=2)
            if result.returncode == 0:
                info['gpu_memory'] = result.stdout.strip()
        except:
            pass

        # Get throttling status
        try:
            result = subprocess.run(['vcgencmd', 'get_throttled'],
                                  capture_output=True, text=True, timeout=2)
            if result.returncode == 0:
                throttled = result.stdout.strip()
                info['throttled'] = throttled
                # Parse throttling flags
                if '0x' in throttled:
                    value = int(throttled.split('0x')[1], 16)
                    info['throttling_status'] = {
                        'under_voltage': bool(value & 0x1),
                        'frequency_capped': bool(value & 0x2),
                        'throttled': bool(value & 0x4),
                        'soft_temp_limit': bool(value & 0x8)
                    }
        except:
            pass

        return info


class GenericLinuxCollector(SystemInfoCollector):
    """Collector for generic Linux systems"""

    @staticmethod
    def get_info() -> dict[str, Any]:
        """Get generic Linux system information"""
        info: dict[str, Any] = {
            "type": "generic",
            "kernel_version": platform.release(),
            "processor": platform.processor() or "Unknown"
        }

        # Try to get CPU model
        try:
            with open('/proc/cpuinfo', 'r') as f:
                for line in f:
                    if 'model name' in line.lower():
                        info['cpu_model'] = line.split(':')[1].strip()
                        break
        except:
            pass

        return info


class ModalixCollector(SystemInfoCollector):
    """Collector for SiMa Modalix (eLxr) on ARK Just a Jetson / Modalix carriers."""

    _POWER_DIR = "/run/ark-jaj/sys-power"
    _BOARD_DIR = "/run/ark-jaj/board"
    _serial: str | None = None
    _at24_dead_buses: set[int] = set()

    @staticmethod
    def _os_release_is_elxr() -> bool:
        """ID= or ID_LIKE= naming eLxr, not the word appearing anywhere in the file."""
        try:
            with open("/etc/os-release", "r") as f:
                for line in f:
                    key, _, value = line.partition("=")
                    if key.strip() not in ("ID", "ID_LIKE"):
                        continue
                    if "elxr" in value.strip().strip("\"'").lower().split():
                        return True
        except OSError:
            pass
        return False

    @classmethod
    def is_modalix(cls) -> bool:
        """Detect a SiMa Modalix SoM.

        The device tree decides: the ARK carrier's model string reads "Just a
        Jetson" whichever module is fitted, so only `compatible` tells the two
        apart. eLxr is the fallback for a board booted without the ARK overlay.
        """
        compat = cls._read_dt_strings("/proc/device-tree/compatible")
        if any("simaai" in c.lower() or "modalix" in c.lower() for c in compat):
            return True
        if "modalix" in (cls._read_dt_string("/proc/device-tree/model") or "").lower():
            return True
        return cls._os_release_is_elxr()

    @staticmethod
    def _read_dt_string(path: str) -> str | None:
        """First NUL-terminated string (model is a single string)."""
        try:
            with open(path, "rb") as f:
                return f.read().split(b"\x00")[0].decode("utf-8", errors="replace").strip()
        except OSError:
            return None

    @staticmethod
    def _read_dt_strings(path: str) -> list[str]:
        """All NUL-separated strings (compatible is a list)."""
        try:
            with open(path, "rb") as f:
                raw = f.read()
            return [
                p.decode("utf-8", errors="replace").strip()
                for p in raw.split(b"\x00")
                if p.strip()
            ]
        except OSError:
            return []

    @staticmethod
    def _read_file(path: str) -> str | None:
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except OSError:
            return None

    @classmethod
    def _read_at24csw_unique_id(cls, bus_num: int) -> str | None:
        """128-bit factory ID from AT24CSW010 security window (addr 0x58, word 0x80).

        Modalix SoM has no /proc/device-tree/serial-number; the on-module 24c128
        is blank. Carrier EEPROM is I2C1 (PAB V3 / JAJ). Same protocol as
        platform/jetson/scripts/jetson_serial_number.py (bus 7 on Jetson).

        A bus that comes back empty is not probed again: the EEPROM is soldered
        down, so a second answer is not coming, and this bus also carries the
        INA238 that the power reading polls.
        """
        if bus_num in cls._at24_dead_buses:
            return None
        try:
            from smbus2 import SMBus
        except ImportError:
            cls._at24_dead_buses.add(bus_num)
            return None
        try:
            bus = SMBus(bus_num)
            try:
                bus.write_byte(0x58, 0x80)
                data = bus.read_i2c_block_data(0x58, 0x80, 16)
            finally:
                bus.close()
        except OSError:
            cls._at24_dead_buses.add(bus_num)
            return None
        if len(data) < 16 or all(b == 0xFF for b in data) or all(b == 0 for b in data):
            cls._at24_dead_buses.add(bus_num)
            return None
        return "".join(f"{b:02x}" for b in data)

    @classmethod
    def _board_serial(cls) -> str:
        """Serial from the sys-power publisher, the carrier EEPROM, or DT.

        Cached once resolved -- the board ID cannot change under a running
        service, and /info is polled every five seconds by the System page. A
        failure is not cached, so the answer still appears if the ark-jaj
        publisher comes up after this service.
        """
        if cls._serial is not None:
            return cls._serial
        serial = (
            cls._read_file(f"{cls._BOARD_DIR}/unique_id")
            or cls._read_file(f"{cls._BOARD_DIR}/unique_id_text")
            or cls._read_at24csw_unique_id(1)
            or cls._read_at24csw_unique_id(7)
            or cls._read_dt_string("/proc/device-tree/serial-number")
        )
        if serial:
            cls._serial = serial
        return serial or "Not available"

    @classmethod
    def get_modalix_info(cls) -> dict[str, Any]:
        """Model/module/serial from DT + AT24CSW unique ID; power from INA238 publisher."""
        model = cls._read_dt_string("/proc/device-tree/model") or "Modalix"
        compat_list = cls._read_dt_strings("/proc/device-tree/compatible")

        # Module: prefer SoM token from compatible (e.g. simaai,modalix-som)
        module = "Modalix SoM"
        for p in compat_list:
            if "modalix-som" in p:
                module = p  # e.g. simaai,modalix-som
                break
            if p.startswith("simaai,") and "modalix" in p:
                module = p

        serial = cls._board_serial()

        # Power: /run/ark-jaj/sys-power from INA238 userspace (or future hwmon)
        # Frontend expects power.total in milliwatts (Jetson jtop convention).
        power_total_mw = 0.0
        voltage_V: float | None = None
        current_A: float | None = None

        def _num(s: str | None) -> float | None:
            if s is None:
                return None
            s = s.strip()
            try:
                return float(s)
            except ValueError:
                return None

        power_uW = _num(cls._read_file(f"{cls._POWER_DIR}/power_uW"))
        voltage_uV = _num(cls._read_file(f"{cls._POWER_DIR}/voltage_uV"))
        current_uA = _num(cls._read_file(f"{cls._POWER_DIR}/current_uA"))
        if power_uW is not None:
            power_total_mw = power_uW / 1000.0
        if voltage_uV is not None:
            voltage_V = voltage_uV / 1e6
        if current_uA is not None:
            current_A = current_uA / 1e6

        if power_uW is None and voltage_V is None:
            # Fallback: in-kernel hwmon ina238 (power1 µW, in1 mV, curr1 mA)
            try:
                for name in os.listdir("/sys/class/hwmon"):
                    base = f"/sys/class/hwmon/{name}"
                    hwname = (cls._read_file(f"{base}/name") or "").lower()
                    if hwname not in ("ina238", "ina2xx"):
                        continue
                    pw = _num(cls._read_file(f"{base}/power1_input"))
                    if pw is not None:
                        power_total_mw = pw / 1000.0
                    vin = _num(cls._read_file(f"{base}/in1_input"))
                    if vin is not None:
                        voltage_V = vin / 1000.0  # mV → V
                    cur = _num(cls._read_file(f"{base}/curr1_input"))
                    if cur is not None:
                        current_A = cur / 1000.0  # mA → A
                    break
            except OSError:
                pass

        # Die temp from INA238 publisher if available (millidegC → °C)
        temperatures: dict[str, float] = {}
        temp_mC = _num(cls._read_file(f"{cls._POWER_DIR}/temp_mC"))
        if temp_mC is not None:
            temperatures["ina238"] = temp_mC / 1000.0

        return {
            "hardware": {
                "type": "modalix",
                "model": model,
                "module": module,
                "serial_number": serial,
            },
            "power": {
                "total": power_total_mw,
                "voltage": voltage_V,
                "current": current_A,
                "temperature": temperatures,
            },
        }


def get_system_info() -> SystemInfo:
    """Collect all system information as a validated SystemInfo model.

    The collectors above return loose dicts (device probes via psutil/jtop);
    this function is the typed boundary — it builds the SystemInfo explicitly,
    so the type checker verifies every field against the contract.
    """
    common = SystemInfoCollector.get_common_info()
    temp_info = SystemInfoCollector.get_temperature_info()

    # Device-agnostic defaults; the branches below override what they can fill.
    # Empty means "this device has no such thing" -- the NVIDIA CUDA stack and the
    # nvpmodel/jetson_clocks pair exist only on Jetson, where the collector always
    # replaces these. The UI renders an empty field as "Not available".
    hardware = Hardware(
        model="Not available",
        module="Not available",
        serial_number="Not available",
        l4t="",
        jetpack="",
    )
    libraries = Libraries(
        cuda="",
        opencv="",
        opencv_cuda=False,
        cudnn="",
        tensorrt="",
        vpi="",
        vulkan="",
    )
    power = Power(
        nvpmodel="",
        jetson_clocks=None,
        total=0,
        temperature={},
    )

    # Modalix first: carrier DT model may include "Just a Jetson" without NVIDIA.
    if ModalixCollector.is_modalix():
        device_type = "modalix"
        mx = ModalixCollector.get_modalix_info()
        hw = mx.get("hardware", {})
        hardware = Hardware(
            type=hw.get("type", "modalix"),
            model=hw.get("model", "Modalix"),
            module=hw.get("module", "Modalix SoM"),
            serial_number=hw.get("serial_number", "Not available"),
            l4t="",
            jetpack="",
        )
        pw = mx.get("power", {})
        power = Power(
            nvpmodel="",
            jetson_clocks=None,
            total=float(pw.get("total", 0) or 0),
            temperature=pw.get("temperature") or {},
            voltage=pw.get("voltage"),
            current=pw.get("current"),
        )
    elif JetsonCollector.is_jetson():
        device_type = "jetson"
        jetson_data = JetsonCollector.get_jetson_info()
        if jetson_data:
            hw = jetson_data.get("hardware", {})
            hardware = Hardware(
                type=hw.get("type", "jetson"),
                model=hw.get("model", "Not available"),
                module=hw.get("module", "Not available"),
                serial_number=hw.get("serial_number", "Not available"),
                l4t=hw.get("l4t", "Not available"),
                jetpack=hw.get("jetpack", "Not available"),
            )
            libs = jetson_data.get("libraries")
            if libs:
                libraries = Libraries(
                    cuda=libs.get("cuda", "Not available"),
                    opencv=libs.get("opencv", "Not available"),
                    opencv_cuda=libs.get("opencv_cuda", False),
                    cudnn=libs.get("cudnn", "Not available"),
                    tensorrt=libs.get("tensorrt", "Not available"),
                    vpi=libs.get("vpi", "Not available"),
                    vulkan=libs.get("vulkan", "Not available"),
                )
            pw = jetson_data.get("power")
            if pw:
                power = Power(
                    nvpmodel=pw.get("nvpmodel", "Unknown"),
                    jetson_clocks=pw.get("jetson_clocks"),
                    total=pw.get("total", 0),
                    temperature=pw.get("temperature", {}),
                )
    elif RaspberryPiCollector.is_raspberry_pi():
        device_type = "pi"
        pi_info = RaspberryPiCollector.get_pi_info()
        hardware = Hardware(
            model=pi_info.get("model", "Raspberry Pi"),
            module="Not available",
            serial_number=pi_info.get("serial_number", "Unknown"),
            l4t="",
            jetpack="",
        )
    else:
        device_type = "generic"
        generic_info = GenericLinuxCollector.get_info()
        hardware = Hardware(
            model=generic_info.get("cpu_model", "Generic Linux System"),
            module="Not available",
            serial_number="Not available",
            l4t="",
            jetpack="",
        )

    network = Network(
        hostname=common["hostname"],
        interfaces=common["network_interfaces"],
    )

    return SystemInfo(
        device_type=device_type,
        hardware=hardware,
        platform=Platform(
            distribution=common["distribution"],
            release=common["codename"],
            kernel=platform.release(),
            python=common["python_version"],
            architecture=common["architecture"],
        ),
        libraries=libraries,
        power=power,
        resources=Resources(
            memory=Usage(
                total=common["memory"]["total"],
                used=common["memory"]["used"],
                available=common["memory"]["available"],
                percent=common["memory"]["percent"],
            ),
            disk=Usage(
                total=common["disk"]["total"],
                used=common["disk"]["used"],
                available=common["disk"]["available"],
                percent=common["disk"]["percent"],
            ),
            disks=[
                DiskVolume(
                    name=d["name"],
                    device=d["device"],
                    mountpoint=d.get("mountpoint") or "",
                    total=float(d["total"]),
                    used=float(d["used"]),
                    available=float(d["available"]),
                    percent=float(d["percent"]),
                    model=d.get("model") or "",
                )
                for d in (common.get("disks") or [])
            ],
            cpu_count=common["cpu_count"],
        ),
        network=network,
        temperature=temp_info or {},
        interfaces=network,
    )


def is_valid_hostname(hostname: str) -> bool:
    """Validate hostname format according to RFC 1123 and RFC 952"""
    if not hostname or len(hostname) > 63:
        return False

    pattern = r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'
    return bool(re.match(pattern, hostname))


def set_hostname(new_hostname: str) -> dict[str, Any]:
    """Set system hostname"""
    try:
        if not is_valid_hostname(new_hostname):
            return {
                "success": False,
                "message": "Invalid hostname format. Use only alphanumeric and hyphens, 63 chars max."
            }

        old_hostname = platform.node()

        # Try hostnamectl first (systemd systems)
        try:
            subprocess.run(["hostnamectl", "set-hostname", new_hostname],
                         check=True, capture_output=True, timeout=5)
        except (subprocess.CalledProcessError, FileNotFoundError):
            # Fallback to hostname command
            subprocess.run(["hostname", new_hostname], check=True, timeout=5)
            # Also update /etc/hostname
            with open('/etc/hostname', 'w') as f:
                f.write(new_hostname + '\n')

        return {
            "success": True,
            "message": f"Hostname changed from {old_hostname} to {new_hostname}. Reboot required."
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Failed to change hostname: {str(e)}"
        }


def camera_platform() -> str:
    if (RaspberryPiCollector.is_raspberry_pi() or os.environ.get("ARK_OS_BOOT_CONFIG")) \
            and camera_overlays.config_path():
        return "pi"
    if (JetsonCollector.is_jetson() or os.environ.get("ARK_OS_JETSON_IO")) and camera_overlays.jetson_supported():
        return "jetson"
    return ""


def start_camera_unit(instance: str, timeout: int) -> None:
    """Run ark-camera-overlays@<instance>, the root oneshot, to completion."""
    unit = f"ark-camera-overlays@{instance}.service"
    try:
        result = subprocess.run(["systemctl", "start", unit], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HTTPException(status_code=500, detail=f"{unit} failed: {e}")
    if result.returncode != 0:
        detail = result.stderr.strip() or f"systemctl start {unit} exited {result.returncode}"
        raise HTTPException(status_code=500, detail=f"{detail}. See journalctl -u {unit}.")


def jetson_overlays() -> tuple[str, list[str]]:
    """jetson-io's CSI header number and overlays. Listing takes root, so the
    unit lists them once per boot into a file this reads."""
    if not os.path.exists(camera_overlays.JETSON_OVERLAYS):
        start_camera_unit("jetson-list", timeout=150)
    with open(camera_overlays.JETSON_OVERLAYS) as fh:
        listed = json.load(fh)
    return str(listed["header"]), [str(name) for name in listed["overlays"]]


def get_camera_settings() -> CameraSettings:
    sensors = [CameraSensor(id=key, name=name) for key, name in camera_overlays.SENSORS.items()]
    reboot_required = os.path.exists(camera_overlays.REBOOT_MARKER)
    platform_name = camera_platform()
    if platform_name == "pi":
        path = camera_overlays.config_path()
        assert path
        with open(path) as fh:
            current = camera_overlays.read(fh.read())
        return CameraSettings(
            platform="pi", supported=True, sensors=sensors,
            ports=[CameraPort(port=port, sensor=current[port]["sensor"], line=current[port]["line"])
                   for port in camera_overlays.PORTS],
            overlays=[], overlay="", default_overlay="", reboot_required=reboot_required,
        )
    if platform_name == "jetson":
        _, overlays = jetson_overlays()
        try:
            with open(camera_overlays.EXTLINUX) as fh:
                booted = camera_overlays.jetson_current(fh.read())
        except OSError:
            booted = ""
        # jetson-io's label may wrap the name (a "CSI " prefix, say); report the
        # overlay it names when there is one.
        overlay = next((name for name in overlays if name and name in booted), booted)
        # The default leaves no name, but while it is what the device booted, the
        # running device tree shows its cameras.
        default_overlay = ""
        cameras = camera_overlays.jetson_booted_cameras()
        if not overlay and not reboot_required and cameras:
            default_overlay = camera_overlays.describe_cameras(overlays, cameras)
        return CameraSettings(
            platform="jetson", supported=True, sensors=[], ports=[],
            overlays=overlays, overlay=overlay, default_overlay=default_overlay,
            reboot_required=reboot_required,
        )
    return CameraSettings(platform="", supported=False, sensors=sensors, ports=[],
                          overlays=[], overlay="", default_overlay="", reboot_required=False)


def autopilot_busy() -> str | None:
    """Why a reboot must wait, from autopilot-manager's details, or None. A
    reboot cuts the companion's MAVLink routing, which an armed vehicle needs,
    and a flash in progress would stop half-written."""
    try:
        with urllib.request.urlopen("http://127.0.0.1:3003/details", timeout=2) as reply:
            details = json.load(reply)
    except (OSError, ValueError):
        return None
    if details.get("armed"):
        return "The vehicle is armed. Disarm it before rebooting."
    if details.get("flashing"):
        return "A flight controller firmware flash is running. Reboot once it finishes."
    return None


@app.get("/info")
def system_info() -> SystemInfo:
    """Get system information. The return type IS the response contract."""
    try:
        return get_system_info()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to collect system information: {e}")


@app.post("/hostname")
def update_hostname(body: HostnameRequest, response: Response) -> MessageResponse:
    """Set the system hostname. `body` is validated against HostnameRequest
    before this runs, so an invalid hostname never reaches here."""
    result = set_hostname(body.hostname)
    if not result["success"]:
        response.status_code = 400
    return MessageResponse(success=result["success"], message=result["message"])


@app.get("/camera")
def camera_settings() -> CameraSettings:
    """The camera sensor each CSI port's overlay loads (Raspberry Pi only)."""
    return get_camera_settings()


@app.post("/camera")
def set_camera(body: CameraRequest) -> CameraSettings:
    """Set the camera overlays the device boots with, through the root
    ark-camera-overlays@ unit: each port's sensor in config.txt on a Raspberry
    Pi, or jetson-io's overlay on a Jetson. It takes effect at the next boot."""
    platform_name = camera_platform()
    if platform_name == "pi":
        if body.cam0 is None or body.cam1 is None:
            raise HTTPException(status_code=422, detail="A Raspberry Pi takes cam0 and cam1.")
        start_camera_unit(f"{body.cam0}_{body.cam1}", timeout=30)
    elif platform_name == "jetson":
        _, overlays = jetson_overlays()
        if body.overlay not in overlays:
            raise HTTPException(status_code=422, detail=f"Not an overlay jetson-io offers: {body.overlay!r}.")
        start_camera_unit(f"jetson-{overlays.index(body.overlay) + 1}", timeout=300)
    else:
        raise HTTPException(status_code=400, detail="This device has no camera overlays to set.")
    return get_camera_settings()


@app.post("/reboot")
def reboot(response: Response) -> MessageResponse:
    """Reboot the device, through the root ark-reboot unit."""
    busy = autopilot_busy()
    if busy:
        response.status_code = 409
        return MessageResponse(success=False, message=busy)
    try:
        result = subprocess.run(["systemctl", "start", "--no-block", "ark-reboot.service"],
                                capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        response.status_code = 500
        return MessageResponse(success=False, message=f"Could not reboot: {e}")
    if result.returncode != 0:
        response.status_code = 500
        return MessageResponse(success=False, message=f"Could not reboot: {result.stderr.strip()}")
    return MessageResponse(success=True, message="Rebooting.")


if __name__ == '__main__':
    host = '127.0.0.1'
    port = int(os.environ.get("PORT", 3004))
    print(f"Starting System Manager on {host}:{port}")
    print("Device type detection in progress...")

    # Quick device detection for startup message
    if ModalixCollector.is_modalix():
        print("Detected: SiMa Modalix")
    elif JetsonCollector.is_jetson():
        print("Detected: NVIDIA Jetson")
    elif RaspberryPiCollector.is_raspberry_pi():
        print("Detected: Raspberry Pi")
    else:
        print("Detected: Generic Linux System")

    # access_log off: the UI polls /info.
    uvicorn.run(app, host=host, port=port, access_log=False)
