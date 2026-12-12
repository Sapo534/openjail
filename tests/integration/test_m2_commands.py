# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time

import pytest

from openjail import resources, state
from openjail.cli import main

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bwrap", "systemd-run", "systemctl")),
    reason="bubblewrap and a systemd user manager are required",
)


@pytest.fixture
def proj(xdg):
    root = xdg["project"]
    assert main(["-C", str(root), "init", "--env", "work", "--profile", "minimal"]) == 0
    yield root
    for name in ("work", "other"):
        main(["-C", str(root), "destroy", name, "--force"])


def append_config(root, body: str) -> None:
    path = root / ".openjail" / "config.toml"
    text = path.read_text()
    if not text.endswith("\n"):
        text += "\n"
    path.write_text(text + body)


def test_apply_and_diff(proj, capsys):
    assert main(["-C", str(proj), "create", "work"]) == 0

    assert main(["-C", str(proj), "diff"]) == 0
    assert "in sync" in capsys.readouterr().out

    append_config(proj, '\n[env.work.resources]\nmemory_max = "1G"\nmemory_high = "768M"\n')
    assert main(["-C", str(proj), "diff"]) == 1
    assert "memory_max" in capsys.readouterr().out

    assert main(["-C", str(proj), "apply", "work"]) == 0
    assert main(["-C", str(proj), "diff"]) == 0

    capsys.readouterr()
    assert main(["-C", str(proj), "inspect", "work", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["live"]["memory_max"] == str(1 * 1024**3)


def test_apply_dry_run_does_not_create(proj, capsys):
    assert main(["-C", str(proj), "apply", "work", "--dry-run"]) == 0
    assert "would create work" in capsys.readouterr().out
    project_id = state.read_project_id(proj)
    assert not state.env_exists(project_id, "work")


def test_reset_wipes_home_but_not_workspace(proj):
    assert main(["-C", str(proj), "create", "work"]) == 0
    assert (
        main(
            [
                "-C",
                str(proj),
                "run",
                "work",
                "--",
                "sh",
                "-c",
                "echo home > ~/keep.txt; echo workspace > ws.txt",
            ]
        )
        == 0
    )
    assert main(["-C", str(proj), "reset", "work", "--yes"]) == 0
    assert (proj / "ws.txt").read_text().strip() == "workspace"

    assert (
        main(
            [
                "-C",
                str(proj),
                "run",
                "work",
                "--",
                "sh",
                "-c",
                "if [ -e ~/keep.txt ]; then echo present > home-status.txt; "
                "else echo gone > home-status.txt; fi",
            ]
        )
        == 0
    )
    assert (proj / "home-status.txt").read_text().strip() == "gone"


def test_prune_removes_orphan_env(proj, xdg, capsys):
    assert main(["-C", str(proj), "create", "work"]) == 0
    assert main(["-C", str(proj), "create", "other", "--profile", "minimal"]) == 0
    config = proj / ".openjail" / "config.toml"
    config.write_text(config.read_text().replace('\n[env.other]\nprofile = "minimal"\n', ""))

    capsys.readouterr()
    assert main(["-C", str(proj), "prune", "--dry-run"]) == 0
    assert "other" in capsys.readouterr().out

    assert main(["-C", str(proj), "prune", "--yes"]) == 0
    project_id = state.read_project_id(proj)
    assert not state.env_exists(project_id, "other")
    assert state.env_exists(project_id, "work")


def test_prune_stale_instance_needs_force(proj, xdg, capsys):
    stale_id = "abcdef0123456789abcd"
    instance = state.instance_dir(stale_id)
    state.ensure_dir(instance / "envs" / "x")
    state.atomic_write(instance / "root", "/nonexistent/project\n")

    capsys.readouterr()
    assert main(["-C", str(proj), "prune", "--dry-run"]) == 0
    assert "use --force" in capsys.readouterr().out
    assert main(["-C", str(proj), "prune", "--yes"]) == 0
    assert instance.exists()

    assert main(["-C", str(proj), "prune", "--yes", "--force"]) == 0
    assert not instance.exists()


def test_config_print(proj, xdg, capsys):
    assert main(["-C", str(proj), "config", "--print"]) == 0
    out = capsys.readouterr().out
    assert "version = 1" in out
    assert "[env.work]" in out

    assert main(["-C", str(proj), "config", "--global", "--print"]) == 0
    out = capsys.readouterr().out
    assert "secrets_paths" in out
    assert (xdg["config"] / "openjail" / "config.toml").exists()


def test_projects_lists_instance(proj, capsys):
    assert main(["-C", str(proj), "create", "work"]) == 0
    capsys.readouterr()
    assert main(["-C", str(proj), "projects", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(item["root"] == str(proj) and item["alive"] for item in payload)


def test_diff_detects_live_drift(proj, capsys):
    assert main(["-C", str(proj), "create", "work"]) == 0
    project_id = state.read_project_id(proj)
    unit = state.slice_name(project_id, "work")
    subprocess.run(
        ["systemctl", "--user", "set-property", unit, "MemoryMax=512M"], check=True
    )

    capsys.readouterr()
    assert main(["-C", str(proj), "diff"]) == 1
    out = capsys.readouterr().out
    assert "memory_max" in out
    assert "live" in out

    assert main(["-C", str(proj), "apply", "work"]) == 0
    assert main(["-C", str(proj), "diff"]) == 0


def test_prune_does_not_kill_busy_session(proj, capsys):
    assert main(["-C", str(proj), "create", "work"]) == 0
    process = subprocess.Popen(
        [sys.executable, "-m", "openjail", "-C", str(proj), "run", "work", "--", "sleep", "20"]
    )
    try:
        time.sleep(2)
        config = proj / ".openjail" / "config.toml"
        config.write_text(config.read_text().replace('\n[env.work]\nprofile = "minimal"\n', ""))
        capsys.readouterr()
        assert main(["-C", str(proj), "prune", "--yes"]) == 0
        assert "use --force" in capsys.readouterr().out
        assert process.poll() is None

        capsys.readouterr()
        assert main(["-C", str(proj), "prune", "--yes", "--force"]) == 0
        process.wait(timeout=15)
    finally:
        if process.poll() is None:
            process.kill()


def test_prune_force_does_not_touch_unreadable_project(proj, xdg, capsys):
    other = xdg["root"] / "broken-project"
    other.mkdir()
    assert main(["-C", str(other), "init", "--env", "work", "--profile", "minimal"]) == 0
    assert main(["-C", str(other), "create", "work"]) == 0
    project_id = state.read_project_id(other)
    instance = state.instance_dir(project_id)
    (other / ".openjail" / "config.toml").write_text("version = 1\nbroken = [\n")

    capsys.readouterr()
    assert main(["-C", str(proj), "prune", "--yes", "--force"]) == 0
    assert "not touched" in capsys.readouterr().out
    assert instance.exists()

    resources.stop_slice(project_id, "work")
    state.remove_tree(instance)
