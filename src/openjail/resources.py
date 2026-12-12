# SPDX-License-Identifier: GPL-3.0-or-later
"""cgroup v2 limits through a systemd user slice.

Verified in M0: MemoryMax/MemoryHigh/MemorySwapMax/TasksMax/CPUQuota apply to the
slice and aggregate across all sessions. memory.oom.group is not exposed by
systemd 262 as a property, so it is written to the cgroup file directly.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from . import state
from .config import EnvConfig
from .errors import RuntimeFailure


def _run(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, capture_output=True, text=True, check=check)
    except FileNotFoundError:
        raise RuntimeFailure(f"missing required command: {args[0]}") from None
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeFailure(f"{' '.join(args)} failed: {detail}") from None


def properties(cfg: EnvConfig) -> dict[str, str]:
    res = cfg.resources
    return {
        "MemoryMax": str(res.memory_max),
        "MemoryHigh": str(res.memory_high),
        "MemorySwapMax": str(res.swap_max),
        "TasksMax": str(res.tasks_max),
        "CPUQuota": f"{res.cpu_quota}%",
    }


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _verify(cgroup: Path, cfg: EnvConfig) -> None:
    res = cfg.resources
    checks = {
        "memory.max": (str(res.memory_max), cgroup / "memory.max"),
        "memory.high": (str(res.memory_high), cgroup / "memory.high"),
        "memory.swap.max": (str(res.swap_max), cgroup / "memory.swap.max"),
        "pids.max": (str(res.tasks_max), cgroup / "pids.max"),
    }
    for label, (expected, path) in checks.items():
        actual = _read(path)
        if actual != expected:
            raise RuntimeFailure(
                f"cgroup limit verification failed for {label}: "
                f"expected {expected}, got {actual!r} ({path})"
            )
    cpu = _read(cgroup / "cpu.max")
    expected_cpu = f"{res.cpu_quota * 1000} 100000"
    if cpu != expected_cpu:
        raise RuntimeFailure(
            f"cgroup limit verification failed for cpu.max: "
            f"expected {expected_cpu!r}, got {cpu!r}"
        )


def ensure_slice(project_id: str, cfg: EnvConfig) -> str:
    name = state.slice_name(project_id, cfg.name)
    _run(["systemctl", "--user", "start", name])
    props = [f"{key}={value}" for key, value in properties(cfg).items()]
    _run(["systemctl", "--user", "set-property", name, *props])

    cgroup = state.slice_cgroup(project_id, cfg.name)
    _verify(cgroup, cfg)

    oom_group = cgroup / "memory.oom.group"
    try:
        oom_group.write_text("1\n")
    except OSError as exc:
        raise RuntimeFailure(f"cannot enable memory.oom.group: {exc}") from None
    return name


def stop_unit(name: str) -> None:
    _run(["systemctl", "--user", "stop", name], check=False)


def stop_slice(project_id: str, env: str) -> None:
    stop_unit(state.slice_name(project_id, env))


def cleanup_project_slice(project_id: str) -> None:
    """Stop the per-project parent slice once no child environment is active."""
    prefix = f"openjail-{project_id[:8]}"
    result = _run(
        [
            "systemctl",
            "--user",
            "list-units",
            f"{prefix}-*.slice",
            "--state=active",
            "--no-legend",
            "--plain",
        ],
        check=False,
    )
    if result.returncode == 0 and not result.stdout.strip():
        _run(["systemctl", "--user", "stop", f"{prefix}.slice"], check=False)


def is_active(project_id: str, env: str) -> bool:
    name = state.slice_name(project_id, env)
    result = _run(["systemctl", "--user", "is-active", "--quiet", name], check=False)
    return result.returncode == 0


def pids(project_id: str, env: str) -> list[int]:
    root = state.slice_cgroup(project_id, env)
    if not root.exists():
        return []
    found: set[int] = set()
    for procs in root.rglob("cgroup.procs"):
        text = _read(procs) or ""
        for line in text.splitlines():
            line = line.strip()
            if line.isdigit():
                found.add(int(line))
    return sorted(found)


def _limit(value: str | None) -> int | str | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return value  # "max" means unlimited and must not equal 0


def live_limits(project_id: str, env: str) -> dict[str, int | str | None] | None:
    cgroup = state.slice_cgroup(project_id, env)
    if not cgroup.is_dir():
        return None
    cpu = _read(cgroup / "cpu.max") or ""
    quota: int | str | None = None
    if cpu and cpu != "max":
        first = cpu.split()[0]
        if first.isdigit():
            quota = int(first) // 1000
    return {
        "memory_max": _limit(_read(cgroup / "memory.max")),
        "memory_high": _limit(_read(cgroup / "memory.high")),
        "swap_max": _limit(_read(cgroup / "memory.swap.max")),
        "tasks_max": _limit(_read(cgroup / "pids.max")),
        "cpu_quota": quota,
    }


def _parse_events(text: str | None) -> dict[str, int]:
    events: dict[str, int] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            events[parts[0]] = int(parts[1])
    return events


def _parse_cpu_stat(text: str | None) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    return values


def unit_pids(unit: str) -> list[int]:
    """PIDs inside a slice unit, using the dash-nested cgroup path."""
    if not unit.endswith(".slice"):
        return []
    parts = unit[: -len(".slice")].split("-")
    if not parts or parts[0] != "openjail":
        return []
    path = state.cgroup_root()
    current = ""
    for index, part in enumerate(parts):
        current = part if index == 0 else f"{current}-{part}"
        path = path / f"{current}.slice"
    if not path.is_dir():
        return []
    found: set[int] = set()
    for procs in path.rglob("cgroup.procs"):
        for line in (_read(procs) or "").splitlines():
            line = line.strip()
            if line.isdigit():
                found.add(int(line))
    return sorted(found)


def list_slices() -> list[dict[str, str]]:
    result = _run(
        [
            "systemctl",
            "--user",
            "list-units",
            "openjail-*.slice",
            "--all",
            "--no-legend",
            "--plain",
        ],
        check=False,
    )
    units: list[dict[str, str]] = []
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].endswith(".slice"):
            units.append(
                {"unit": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3]}
            )
    return units


def stats(project_id: str, env: str) -> dict[str, int | str | None]:
    cgroup = state.slice_cgroup(project_id, env)
    cpu_stat = _parse_cpu_stat(_read(cgroup / "cpu.stat"))
    usage = cpu_stat.get("usage_usec")
    events = _parse_events(_read(cgroup / "memory.events"))
    return {
        "slice": state.slice_name(project_id, env),
        "cgroup": str(cgroup),
        "active": is_active(project_id, env),
        "memory_current": _int(_read(cgroup / "memory.current")),
        "memory_max": _read(cgroup / "memory.max"),
        "memory_peak": _int(_read(cgroup / "memory.peak")),
        "memory_swap_current": _int(_read(cgroup / "memory.swap.current")),
        "pids_current": _int(_read(cgroup / "pids.current")),
        "pids_max": _read(cgroup / "pids.max"),
        "cpu_max": _read(cgroup / "cpu.max"),
        "cpu_usage_usec": usage,
        "cpu_nr_throttled": cpu_stat.get("nr_throttled"),
        "cpu_throttled_usec": cpu_stat.get("throttled_usec"),
        "memory_oom": events.get("oom"),
        "memory_oom_kill": events.get("oom_kill"),
    }


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None
