"""Synthetic Linux preflight only. No databases, networking or production targets."""
import datetime
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import time

GIB = 1024**3
MIB = 1024**2
LIMITS = {"disk_min": 15*GIB, "initial_memory_min": 4*GIB,
          "runtime_memory_min": 3*GIB, "cpu_max": "25000 100000",
          "memory_max": 384*MIB, "swap_max": 0, "io_bps": 8*MIB}


def command(args):
    # Never print command output on errors: it is not part of the numeric evidence.
    r = subprocess.run(args, text=True, capture_output=True, timeout=12, check=False)
    if r.returncode:
        raise RuntimeError("command_failed")
    return r.stdout.strip()


def numbers(path, colon=False):
    result = {}
    for line in Path(path).read_text().splitlines():
        parts = line.replace(":", "").split() if colon else line.split()
        if len(parts) >= 2:
            result[parts[0]] = int(parts[1])
    return result


def psi(path):
    result = {}
    for line in Path(path).read_text().splitlines():
        name, *fields = line.split()
        result[name] = {k: (int(v) if k == "total" else float(v))
                        for k, v in (x.split("=") for x in fields)}
    if set(result) != {"some", "full"}:
        raise ValueError("psi_incomplete")
    for row in result.values():
        if set(row) != {"avg10", "avg60", "avg300", "total"}:
            raise ValueError("psi_incomplete")
        if any(not math.isfinite(v) or v < 0 for v in row.values()):
            raise ValueError("psi_invalid")
    return result


def snapshot(workspace):
    mem = numbers("/proc/meminfo", True)
    vm = numbers("/proc/vmstat")
    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return {"utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "available_bytes": mem["MemAvailable"]*1024,
            "disk_available_bytes": shutil.disk_usage(workspace).free,
            "psi": psi("/proc/pressure/memory"), "pswpout": vm["pswpout"],
            "oom_kill": vm["oom_kill"], "cpu_ticks": cpu}


def gate(s, baseline=None, initial=False):
    errors = []
    for key in ("available_bytes", "disk_available_bytes", "pswpout", "oom_kill"):
        if type(s[key]) is not int or s[key] < 0:
            return ["invalid_observation"]
    if s["disk_available_bytes"] < LIMITS["disk_min"]:
        errors.append("disk_below_15_GiB")
    if s["available_bytes"] < LIMITS["initial_memory_min" if initial else "runtime_memory_min"]:
        errors.append("memory_reserve")
    full = s["psi"]["full"]["avg10"]
    if not math.isfinite(full) or full < 0:
        errors.append("invalid_psi")
    elif full > 0:
        errors.append("global_memory_full_psi_positive")
    if baseline:
        if s["pswpout"] > baseline["pswpout"]:
            errors.append("new_swap_out")
        if s["oom_kill"] > baseline["oom_kill"]:
            errors.append("new_oom")
    return errors


def verify_caps(caps, device):
    reasons = []
    for key, expected in (("cpu.max", LIMITS["cpu_max"]),
                          ("memory.max", str(LIMITS["memory_max"])),
                          ("memory.swap.max", "0"), ("pids.max", "16")):
        if caps.get(key) != expected:
            reasons.append("cap_mismatch_" + key)
    rows = {}
    for line in caps.get("io.max", "").splitlines():
        fields = line.split()
        if fields:
            rows[fields[0]] = dict(p.split("=") for p in fields[1:])
    expected = str(LIMITS["io_bps"])
    if rows.get(device, {}).get("rbps") != expected or rows.get(device, {}).get("wbps") != expected:
        reasons.append("io_caps_unverified")
    return reasons


def main():
    result = {"schema": 1, "scope": "synthetic_preflight_only", "limits": LIMITS,
              "samples": [], "reasons": [], "database_copy": False,
              "cache_reader_qualified": False, "cleanup_verified": False}
    unit = "sqlite-rsync-preflight-" + str(os.getpid()) + ".service"
    attempted_unit = False
    cgroup = None
    try:
        if (platform.system() != "Linux" or os.environ.get("GITHUB_ACTIONS") != "true"
                or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
                or os.environ.get("LAB_PUBLIC") != "true"):
            raise RuntimeError("public_hosted_linux_required")
        release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
        if release.get("ID", "").strip('"') != "ubuntu" or release.get("VERSION_ID", "").strip('"') != "24.04":
            raise RuntimeError("ubuntu_24_04_required")
        workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
        result["environment"] = {"os": "Ubuntu 24.04", "architecture": platform.machine(),
                                  "kernel": platform.release(), "logical_cpus": os.cpu_count()}
        controllers = Path("/sys/fs/cgroup/cgroup.controllers").read_text().split()
        result["controllers"] = controllers
        if not {"cpu", "memory", "io", "pids"} <= set(controllers):
            result["reasons"].append("cgroup_v2_controllers_missing")
        first = snapshot(workspace)
        result["samples"].append(first)
        result["reasons"] += gate(first, initial=True)
        result["filesystem"] = command(["findmnt", "-n", "-o", "FSTYPE", "-T", str(workspace)])
        device = command(["findmnt", "-n", "-o", "MAJ:MIN", "-T", str(workspace)])
        if not re.fullmatch(r"\d+:\d+", device) or not Path("/sys/dev/block", device).exists():
            result["reasons"].append("block_device_unverified")
        else:
            block = Path("/sys/dev/block", device).resolve()
            if (block/"partition").exists():
                device = (block.parent/"dev").read_text().strip()
            result["io_device_major_minor"] = device
        if result["reasons"]:
            return result
        command(["sudo", "-n", "true"])
        properties = ["CPUQuota=25%", "CPUQuotaPeriodSec=100ms",
                      "MemoryMax="+str(LIMITS["memory_max"]), "MemorySwapMax=0",
                      "TasksMax=16", "RuntimeMaxSec=45", "TimeoutStopSec=3",
                      "MemoryAccounting=yes", "IOAccounting=yes", "CPUAccounting=yes",
                      "IOReadBandwidthMax=/dev/block/"+device+" "+str(LIMITS["io_bps"]),
                      "IOWriteBandwidthMax=/dev/block/"+device+" "+str(LIMITS["io_bps"])]
        attempted_unit = True
        command(["sudo", "-n", "systemd-run", "--quiet", "--collect", "--unit="+unit]
                + ["--property="+p for p in properties] + ["/usr/bin/sleep", "40"])
        rel = command(["systemctl", "show", unit, "--property=ControlGroup", "--value"])
        if not rel.startswith("/system.slice/") or Path(rel).name != unit:
            raise RuntimeError("unexpected_cgroup")
        cgroup = Path("/sys/fs/cgroup" + rel)
        caps = {p: (cgroup/p).read_text().strip()
                for p in ("cpu.max", "memory.max", "memory.swap.max", "io.max", "pids.max")}
        result["cgroup_readback"] = caps
        result["reasons"] += verify_caps(caps, device)
        pids = (cgroup/"cgroup.procs").read_text().split()
        result["probe_process_count"] = len(pids)
        if not pids or any(not ("0::"+rel) in Path("/proc", pid, "cgroup").read_text().splitlines() for pid in pids):
            result["reasons"].append("probe_membership_unverified")
        if result["reasons"]:
            return result
        # A sleeping process only; no CPU, memory, disk or database load test.
        for _ in range(3):
            time.sleep(1)
            s = snapshot(workspace)
            s["probe_memory_current"] = int((cgroup/"memory.current").read_text())
            s["probe_swap_current"] = int((cgroup/"memory.swap.current").read_text())
            s["probe_memory_events"] = numbers(cgroup/"memory.events")
            s["probe_psi"] = psi(cgroup/"memory.pressure")
            result["samples"].append(s)
            result["reasons"] += gate(s, first)
            if s["probe_swap_current"] or any(s["probe_memory_events"].get(k, 0) for k in ("max", "oom", "oom_kill")):
                result["reasons"].append("probe_memory_event")
            if s["probe_psi"]["full"]["avg10"] > 0:
                result["reasons"].append("probe_memory_pressure")
            if result["reasons"]:
                break
    except Exception as e:
        # Only the exception class is public. No arbitrary command/environment output.
        result["reasons"].append("observation_failed_" + type(e).__name__)
    finally:
        if attempted_unit:
            try:
                command(["sudo", "-n", "systemctl", "stop", unit])
                for _ in range(10):
                    if cgroup is None or not cgroup.exists():
                        break
                    time.sleep(0.1)
                state = command(["systemctl", "show", unit, "--property=ActiveState", "--value"])
                result["cleanup_verified"] = state == "inactive" and (cgroup is None or not cgroup.exists())
            except Exception:
                result["cleanup_verified"] = False
            if not result["cleanup_verified"]:
                result["reasons"].append("cleanup_unverified")
        else:
            result["cleanup_verified"] = True
        result["reasons"] = sorted(set(result["reasons"]))
        result["verdict"] = "PREFLIGHT_PASS_ONLY" if not result["reasons"] else "PREFLIGHT_REFUSED"
        print("PREFLIGHT_JSON=" + json.dumps(result, sort_keys=True))
    return result


if __name__ == "__main__":
    outcome = main()
    raise SystemExit(0 if outcome["verdict"] == "PREFLIGHT_PASS_ONLY" else 1)
