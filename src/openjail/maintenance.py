# SPDX-License-Identifier: GPL-3.0-or-later
"""Drift detection and orphan scanning for the maintenance commands."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import project, resources, state
from .config import EnvConfig, format_bytes
from .errors import OpenJailError

MEMORY_FIELDS = frozenset({"memory_max", "memory_high", "swap_max", "tmp_size", "storage_soft_max"})


def flatten(config_dict: dict[str, Any]) -> dict[str, Any]:
    resources_dict = config_dict.get("resources", {})
    return {
        "profile": config_dict.get("profile"),
        "workspace": config_dict.get("workspace"),
        "workspace_mode": config_dict.get("workspace_mode"),
        "usr": config_dict.get("usr"),
        "git": config_dict.get("git"),
        "network": config_dict.get("network_mode"),
        "network_allow": list(config_dict.get("network_allow", [])),
        "network_ports": list(config_dict.get("network_ports", [])),
        "network_allow_private": config_dict.get("network_allow_private"),
        "seccomp": config_dict.get("security_seccomp"),
        "secrets": list(config_dict.get("secrets", [])),
        "vars": dict(config_dict.get("vars", {})),
        "cpu_quota": resources_dict.get("cpu_quota"),
        "memory_max": resources_dict.get("memory_max"),
        "memory_high": resources_dict.get("memory_high"),
        "swap_max": resources_dict.get("swap_max"),
        "tasks_max": resources_dict.get("tasks_max"),
        "nofile": resources_dict.get("nofile"),
        "tmp_size": resources_dict.get("tmp_size"),
        "storage_soft_max": config_dict.get("storage_soft_max"),
    }


def format_value(field: str, value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int) and field in MEMORY_FIELDS:
        return format_bytes(value)
    if field == "cpu_quota":
        return f"{value}%"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) or "-"
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return str(value)


def diff_applied(applied: dict[str, Any], current: dict[str, Any]) -> list[dict[str, Any]]:
    old = flatten(applied)
    new = flatten(current)
    changes: list[dict[str, Any]] = []
    for field in new:
        if old.get(field) != new[field]:
            changes.append(
                {
                    "field": field,
                    "layer": "applied",
                    "applied": old.get(field),
                    "config": new[field],
                }
            )
    return changes


def diff_live(cfg: EnvConfig, limits: dict[str, int] | None) -> list[dict[str, Any]]:
    if limits is None:
        return []
    changes: list[dict[str, Any]] = []
    current = {
        "memory_max": cfg.resources.memory_max,
        "memory_high": cfg.resources.memory_high,
        "swap_max": cfg.resources.swap_max,
        "tasks_max": cfg.resources.tasks_max,
        "cpu_quota": cfg.resources.cpu_quota,
    }
    for field, expected in current.items():
        actual = limits.get(field)
        if actual != expected:
            changes.append(
                {
                    "field": field,
                    "layer": "live",
                    "applied": actual,
                    "config": expected,
                }
            )
    return changes


def diff_env(project_id: str | None, cfg: EnvConfig) -> dict[str, Any]:
    result: dict[str, Any] = {
        "env": cfg.name,
        "created": False,
        "differences": [],
    }
    if project_id is None or not state.env_exists(project_id, cfg.name):
        return result
    result["created"] = True
    meta = state.read_meta(project_id, cfg.name)
    if meta and isinstance(meta.get("config"), dict):
        result["differences"].extend(diff_applied(meta["config"], cfg.to_dict()))
    limits = resources.live_limits(project_id, cfg.name)
    result["differences"].extend(diff_live(cfg, limits))
    return result


def scan_instances() -> list[dict[str, Any]]:
    base = state.data_dir() / "instances"
    if not base.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for instance in sorted(base.iterdir()):
        if instance.is_symlink() or not instance.is_dir():
            continue
        if not state.ID_RE.match(instance.name):
            continue
        root_file = instance / "root"
        try:
            root = root_file.read_text().strip()
        except (OSError, UnicodeDecodeError):
            root = None
        alive = bool(root) and (Path(root) / ".openjail" / "config.toml").exists()
        envs_root = instance / "envs"
        envs = (
            sorted(
                entry.name
                for entry in envs_root.iterdir()
                if entry.is_dir() and not entry.is_symlink() and state.ENV_RE.match(entry.name)
            )
            if envs_root.is_dir()
            else []
        )
        declared: list[str] | None = None
        config_error: str | None = None
        if alive:
            try:
                declared = project.env_names(project.load_project(Path(root)))
            except OpenJailError as exc:
                config_error = str(exc)
        found.append(
            {
                "id": instance.name,
                "path": str(instance),
                "root": root,
                "alive": alive,
                "envs": envs,
                "declared": declared,
                "config_error": config_error,
            }
        )
    return found


def prune_plan(*, force: bool) -> dict[str, list[dict[str, Any]]]:
    plan: dict[str, list[dict[str, Any]]] = {
        "envs": [],
        "busy": [],
        "busy_slices": [],
        "instances": [],
        "slices": [],
        "unreachable": [],
        "unreadable": [],
    }
    instances = scan_instances()
    known_prefixes = {info["id"][:8] for info in instances}

    for info in instances:
        if not info["alive"]:
            entry = {
                "id": info["id"],
                "path": info["path"],
                "root": info["root"],
                "reason": "project root is missing",
            }
            plan["instances" if force else "unreachable"].append(entry)
            continue
        if info["declared"] is None:
            # The project exists but its config cannot be parsed. Never delete
            # runtime in that state: a typo must not cost the agent's home.
            plan["unreadable"].append(
                {
                    "id": info["id"],
                    "root": info["root"],
                    "reason": info.get("config_error") or "config is unreadable",
                }
            )
            continue
        for env in info["envs"]:
            if env in info["declared"]:
                continue
            entry = {
                "id": info["id"],
                "env": env,
                "path": str(state.env_dir(info["id"], env)),
                "project": info["root"],
            }
            running = resources.pids(info["id"], env)
            if running and not force:
                entry["reason"] = f"{len(running)} process(es) are still running"
                plan["busy"].append(entry)
            else:
                plan["envs"].append(entry)

    planned_units = {state.slice_name(item["id"], item["env"]) for item in plan["envs"]}
    busy_units = {state.slice_name(item["id"], item["env"]) for item in plan["busy"]}

    for unit in resources.list_slices():
        name = unit["unit"]
        if name == "openjail.slice":
            continue
        rest = name[len("openjail-") : -len(".slice")]
        prefix, _, env = rest.partition("-")
        orphan = prefix not in known_prefixes
        if not orphan and env:
            info = next((item for item in instances if item["id"][:8] == prefix), None)
            orphan = (
                info is not None
                and info["declared"] is not None
                and env not in info["declared"]
            )
        if not orphan or unit["active"] != "active":
            continue
        if name in planned_units or name in busy_units:
            continue
        running = resources.unit_pids(name)
        if running and not force:
            plan["busy_slices"].append(
                {
                    "unit": name,
                    "reason": f"{len(running)} process(es) are still running",
                }
            )
        else:
            plan["slices"].append({"unit": name, "reason": "no matching environment"})
    return plan


def has_work(plan: dict[str, list[dict[str, Any]]]) -> bool:
    return any(plan[key] for key in ("envs", "instances", "slices"))
