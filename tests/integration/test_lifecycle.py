# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time

import pytest

from openjail.cli import main

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bwrap", "systemd-run", "systemctl")),
    reason="bubblewrap and a systemd user manager are required",
)


@pytest.fixture
def project(xdg):
    root = xdg["project"]
    assert main(["-C", str(root), "init", "--env", "demo", "--profile", "minimal"]) == 0
    yield root
    for name in ("demo", "other"):
        main(["-C", str(root), "destroy", name, "--force"])


def test_lifecycle(project, capsys):
    assert main(["-C", str(project), "create", "demo"]) == 0
    assert (
        main(["-C", str(project), "run", "demo", "--", "sh", "-c", "echo hi > out.txt"]) == 0
    )
    assert (project / "out.txt").read_text().strip() == "hi"

    assert main(["-C", str(project), "status", "--json"]) == 0
    payload = capsys.readouterr().out
    assert '"demo"' in payload

    assert main(["-C", str(project), "inspect", "demo", "--json"]) == 0
    assert '"slice"' in capsys.readouterr().out

    assert main(["-C", str(project), "destroy", "demo"]) == 0
    assert main(["-C", str(project), "status"]) == 0
    assert "no" in capsys.readouterr().out


def test_security_invariants(project):
    script = """#!/bin/sh
{
  echo "uid=$(id -u)"
  echo "cap=$(awk '/^CapEff/{print $2}' /proc/self/status)"
  echo "nnp=$(awk '/^NoNewPrivs/{print $2}' /proc/self/status)"
  echo "run=$(ls -A /run | wc -l)"
  echo "ssh=$(if [ -e /home/sapo/.ssh ]; then echo yes; else echo no; fi)"
  echo "hosthome=$(if [ -e /home/sapo ]; then echo yes; else echo no; fi)"
  echo "usr=$(if touch /usr/x 2>/dev/null; then echo rw; else echo ro; fi)"
} > facts
if unshare -U true 2>/dev/null; then
  echo "userns=yes" >> facts
else
  echo "userns=no" >> facts
fi
python3 - <<'PY' >> facts
import socket
try:
    socket.create_connection(("1.1.1.1", 53), 1)
    print("net=open")
except OSError:
    print("net=closed")
PY
"""
    (project / "check.sh").write_text(script)
    assert main(["-C", str(project), "create", "demo"]) == 0
    assert main(["-C", str(project), "run", "demo", "--", "sh", "check.sh"]) == 0
    facts = dict(
        line.split("=", 1)
        for line in (project / "facts").read_text().splitlines()
        if "=" in line
    )
    assert facts["uid"] == str(os.getuid())
    assert facts["cap"] == "0000000000000000"
    assert facts["nnp"] == "1"
    assert facts["run"] == "0"
    assert facts["ssh"] == "no"
    assert facts["hosthome"] == "no"
    assert facts["usr"] == "ro"
    assert facts["userns"] == "no"
    assert facts["net"] == "closed"


def test_create_appends_missing_env(project):
    assert main(["-C", str(project), "create", "other", "--profile", "minimal"]) == 0
    text = (project / ".openjail" / "config.toml").read_text()
    assert "[env.other]" in text


def test_policy_violation_exits_4(project, xdg):
    config_dir = xdg["config"] / "openjail"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text('[policy]\nmax_memory = "1G"\n')
    assert main(["-C", str(project), "create", "demo"]) == 4


def test_destroy_refuses_live_sessions(project):
    assert main(["-C", str(project), "create", "demo"]) == 0
    process = subprocess.Popen(
        [sys.executable, "-m", "openjail", "-C", str(project), "run", "demo", "--", "sleep", "20"]
    )
    try:
        time.sleep(2)
        assert main(["-C", str(project), "destroy", "demo"]) == 6
        assert main(["-C", str(project), "destroy", "demo", "--force"]) == 0
    finally:
        process.wait(timeout=15)
