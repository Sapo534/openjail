# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import shutil

import pytest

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
    main(["-C", str(root), "destroy", "work", "--force"])


def run_probe(proj, script: str, output: str = "facts") -> str:
    (proj / "probe.py").write_text(script)
    assert main(["-C", str(proj), "create", "work"]) == 0
    assert (
        main(["-C", str(proj), "run", "work", "--", "sh", "-c", f"python3 probe.py > {output}"])
        == 0
    )
    return (proj / output).read_text()


def test_seccomp_blocks_dangerous_syscalls(proj):
    script = """\
import ctypes

libc = ctypes.CDLL(None, use_errno=True)
for name, number, args in (
    ("io_uring_setup", 425, (0, 0)),
    ("perf_event_open", 298, (0, 0, -1, -1, 0)),
    ("keyctl", 250, (0, 0, 0, 0, 0)),
):
    ctypes.set_errno(0)
    libc.syscall(number, *args)
    print(name, ctypes.get_errno())

status = dict(line.split(":", 1) for line in open("/proc/self/status"))
print("seccomp", status["Seccomp"].strip())
print("filters", status.get("Seccomp_filters", "0").strip())
"""
    facts = run_probe(proj, script)
    assert "io_uring_setup 1" in facts, facts
    assert "perf_event_open 1" in facts, facts
    assert "keyctl 1" in facts, facts
    assert "seccomp 2" in facts, facts
    assert int(facts.split("filters ")[1].split()[0]) >= 1


def test_proc_kernel_files_are_masked(proj):
    script = """\
for path in ("/proc/kallsyms", "/proc/kcore"):
    try:
        data = open(path, "rb").read(64)
        print(path, len(data))
    except OSError as exc:
        print(path, "error", exc.errno)
"""
    facts = run_probe(proj, script)
    assert "/proc/kallsyms 0" in facts, facts
    assert "/proc/kcore 0" in facts, facts


def test_normal_toolchain_still_works(proj):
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
                "python3 -c 'print(1)' >/dev/null && echo ok > toolchain.txt && ls >/dev/null",
            ]
        )
        == 0
    )
    assert (proj / "toolchain.txt").read_text().strip() == "ok"


def test_seccomp_off_needs_global_policy(proj, xdg):
    path = proj / ".openjail" / "config.toml"
    path.write_text(path.read_text() + '\n[env.work.security]\nseccomp = "off"\n')
    assert main(["-C", str(proj), "create", "work"]) == 4

    global_dir = xdg["config"] / "openjail"
    global_dir.mkdir(parents=True, exist_ok=True)
    (global_dir / "config.toml").write_text("[policy]\nallow_seccomp_off = true\n")
    assert main(["-C", str(proj), "apply", "work"]) == 0

    script = """\
status = dict(line.split(":", 1) for line in open("/proc/self/status"))
print("seccomp", status["Seccomp"].strip())
"""
    facts = run_probe(proj, script, output="off-facts")
    assert "seccomp 0" in facts, facts
