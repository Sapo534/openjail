# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from types import SimpleNamespace

import pytest
from helpers import write_project

from openjail import maintenance, state
from openjail.config import GIB, MIB
from openjail.errors import ConfigError


def cfg_dict(memory_max: int = 2 * GIB, cpu: int = 200) -> dict:
    return {
        "profile": "minimal",
        "workspace": ".",
        "workspace_mode": "rw",
        "usr": "ro",
        "git": "rw",
        "resources": {
            "cpu_quota": cpu,
            "memory_max": memory_max,
            "memory_high": memory_max // 2,
            "swap_max": 0,
            "tasks_max": 256,
            "nofile": 4096,
            "tmp_size": 128 * MIB,
        },
        "storage_soft_max": 10 * GIB,
        "network_mode": "off",
        "secrets": [],
        "vars": {},
    }


def test_flatten_covers_all_fields():
    flat = maintenance.flatten(cfg_dict())
    assert flat["memory_max"] == 2 * GIB
    assert flat["cpu_quota"] == 200
    assert flat["network"] == "off"
    assert flat["secrets"] == []


def test_applied_diff_reports_changed_fields_only():
    changes = maintenance.diff_applied(cfg_dict(), cfg_dict(memory_max=1 * GIB, cpu=400))
    fields = {change["field"] for change in changes}
    assert fields == {"memory_max", "memory_high", "cpu_quota"}
    assert all(change["layer"] == "applied" for change in changes)


def test_live_diff_reports_live_layer():
    cfg = SimpleNamespace(
        resources=SimpleNamespace(
            memory_max=1 * GIB, memory_high=512 * MIB, swap_max=0, tasks_max=256, cpu_quota=400
        )
    )
    limits = {
        "memory_max": 2 * GIB,
        "memory_high": 1 * GIB,
        "swap_max": 0,
        "tasks_max": 256,
        "cpu_quota": 200,
    }
    changes = maintenance.diff_live(cfg, limits)
    assert {change["field"] for change in changes} == {"memory_max", "memory_high", "cpu_quota"}
    assert all(change["layer"] == "live" for change in changes)


def test_live_diff_without_cgroup_is_empty():
    cfg = SimpleNamespace(
        resources=SimpleNamespace(
            memory_max=1, memory_high=1, swap_max=0, tasks_max=1, cpu_quota=100
        )
    )
    assert maintenance.diff_live(cfg, None) == []


def test_format_value():
    assert maintenance.format_value("memory_max", 2 * GIB) == "2G"
    assert maintenance.format_value("cpu_quota", 400) == "400%"
    assert maintenance.format_value("secrets", []) == "-"
    assert maintenance.format_value("secrets", ["/a"]) == "/a"


def test_scan_instances_marks_stale_root(xdg):
    root = xdg["root"] / "app"
    root.mkdir()
    write_project(root, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    state.ensure_dir(state.env_dir("0123456789abcdef0123", "work"))
    state.atomic_write(state.instance_dir("0123456789abcdef0123") / "root", str(root) + "\n")

    state.ensure_dir(state.instance_dir("fedcba98765432100123") / "envs" / "gone")
    state.atomic_write(
        state.instance_dir("fedcba98765432100123") / "root", "/nonexistent/project\n"
    )

    instances = {info["id"]: info for info in maintenance.scan_instances()}
    live = instances["0123456789abcdef0123"]
    assert live["alive"] is True
    assert live["declared"] == ["work"]
    assert live["envs"] == ["work"]
    assert instances["fedcba98765432100123"]["alive"] is False


def test_prune_plan_finds_orphans_and_stale(xdg, monkeypatch):
    root = xdg["root"] / "app"
    root.mkdir()
    write_project(root, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    pid = "0123456789abcdef0123"
    state.ensure_dir(state.env_dir(pid, "work"))
    state.ensure_dir(state.env_dir(pid, "orphan"))
    state.atomic_write(state.instance_dir(pid) / "root", str(root) + "\n")

    stale = "fedcba98765432100123"
    state.ensure_dir(state.instance_dir(stale) / "envs" / "x")
    state.atomic_write(state.instance_dir(stale) / "root", "/nonexistent/project\n")

    monkeypatch.setattr(maintenance.resources, "list_slices", lambda: [])

    plan = maintenance.prune_plan(force=False)
    assert [item["env"] for item in plan["envs"]] == ["orphan"]
    assert [item["id"] for item in plan["unreachable"]] == [stale]
    assert plan["instances"] == []
    assert maintenance.has_work(plan) is True

    forced = maintenance.prune_plan(force=True)
    assert [item["id"] for item in forced["instances"]] == [stale]
    assert forced["unreachable"] == []


def test_prune_plan_stops_orphan_slices(xdg, monkeypatch):
    monkeypatch.setattr(
        maintenance.resources,
        "list_slices",
        lambda: [
            {
                "unit": "openjail-aaaaaaaa-work.slice",
                "load": "loaded",
                "active": "active",
                "sub": "active",
            },
            {"unit": "openjail.slice", "load": "loaded", "active": "active", "sub": "active"},
        ],
    )
    plan = maintenance.prune_plan(force=False)
    assert [item["unit"] for item in plan["slices"]] == ["openjail-aaaaaaaa-work.slice"]


def test_remove_tree_handles_mode_000(tmp_path):
    tree = tmp_path / "overlay" / "work" / "work"
    tree.mkdir(parents=True)
    tree.chmod(0o000)
    state.remove_tree(tmp_path / "overlay")
    assert not (tmp_path / "overlay").exists()


def test_prune_plan_marks_running_orphan_as_busy(xdg, monkeypatch):
    root = xdg["root"] / "app"
    root.mkdir()
    write_project(root, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    pid = "0123456789abcdef0123"
    state.ensure_dir(state.env_dir(pid, "work"))
    state.ensure_dir(state.env_dir(pid, "orphan"))
    state.atomic_write(state.instance_dir(pid) / "root", str(root) + "\n")

    monkeypatch.setattr(maintenance.resources, "list_slices", lambda: [])
    monkeypatch.setattr(maintenance.resources, "pids", lambda project_id, env: [123])

    plan = maintenance.prune_plan(force=False)
    assert plan["envs"] == []
    assert [item["env"] for item in plan["busy"]] == ["orphan"]

    forced = maintenance.prune_plan(force=True)
    assert [item["env"] for item in forced["envs"]] == ["orphan"]
    assert forced["busy"] == []


def test_remove_tree_refuses_symlink(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(ConfigError, match="refusing"):
        state.remove_tree(link)
    assert target.exists()


def test_prune_skips_unreadable_config(xdg, monkeypatch):
    root = xdg["root"] / "broken"
    root.mkdir()
    write_project(root, "version = 1\nbroken = [\n")
    pid = "0123456789abcdef0123"
    state.ensure_dir(state.env_dir(pid, "work"))
    state.atomic_write(state.instance_dir(pid) / "root", str(root) + "\n")

    monkeypatch.setattr(maintenance.resources, "list_slices", lambda: [])
    plan = maintenance.prune_plan(force=True)
    assert plan["instances"] == []
    assert [item["id"] for item in plan["unreadable"]] == [pid]


def test_prune_does_not_stop_busy_slice(xdg, monkeypatch):
    monkeypatch.setattr(
        maintenance.resources,
        "list_slices",
        lambda: [
            {
                "unit": "openjail-aaaaaaaa-work.slice",
                "load": "loaded",
                "active": "active",
                "sub": "active",
            }
        ],
    )
    monkeypatch.setattr(maintenance.resources, "unit_pids", lambda unit: [4242])

    plan = maintenance.prune_plan(force=False)
    assert plan["slices"] == []
    assert [item["unit"] for item in plan["busy_slices"]] == ["openjail-aaaaaaaa-work.slice"]

    forced = maintenance.prune_plan(force=True)
    assert [item["unit"] for item in forced["slices"]] == ["openjail-aaaaaaaa-work.slice"]


def test_rm_env_dir_refuses_symlink(xdg):
    pid = "0123456789abcdef0123"
    live = state.ensure_dir(state.env_dir(pid, "live"))
    link = state.env_dir(pid, "old")
    link.symlink_to(live, target_is_directory=True)
    with pytest.raises(ConfigError, match="symlink"):
        state.rm_env_dir(pid, "old")
    assert live.exists()


def test_env_dir_rejects_traversal(xdg):
    with pytest.raises(ConfigError):
        state.env_dir("0123456789abcdef0123", "../escape")


def test_live_diff_treats_max_as_a_different_value():
    cfg = SimpleNamespace(
        resources=SimpleNamespace(
            memory_max=2 * GIB, memory_high=1 * GIB, swap_max=0, tasks_max=256, cpu_quota=200
        )
    )
    limits = {
        "memory_max": 2 * GIB,
        "memory_high": 1 * GIB,
        "swap_max": "max",
        "tasks_max": 256,
        "cpu_quota": 200,
    }
    changes = maintenance.diff_live(cfg, limits)
    assert [change["field"] for change in changes] == ["swap_max"]
