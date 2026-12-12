# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import config, project, sandbox, seccomp, state
from .errors import OpenJailError


class Report:
    def __init__(self) -> None:
        self.items: list[tuple[bool | None, str, str, bool]] = []

    def ok(self, label: str, detail: str = "") -> None:
        self.items.append((True, label, detail, True))

    def fail(self, label: str, detail: str = "") -> None:
        self.items.append((False, label, detail, True))

    def warn(self, label: str, detail: str = "") -> None:
        self.items.append((None, label, detail, False))

    def failed(self) -> bool:
        return any(ok is False for ok, _, _, _ in self.items)

    def render(self) -> None:
        for ok, label, detail, _ in self.items:
            prefix = "[ok]  " if ok else ("[FAIL]" if ok is False else "[warn]")
            line = f"{prefix} {label}"
            if detail:
                line += f"  {detail}"
            print(line)


def _run(args: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(args, capture_output=True, text=True)
    except FileNotFoundError:
        return None


def run(ctx, *, security: bool = False) -> int:
    report = Report()
    _platform(report)
    _bubblewrap(report)
    _systemd(report)
    _userns(report)
    _delegation(report)
    if ctx is not None:
        _project_checks(report, ctx)
    if security:
        _security(report, ctx)
    report.render()
    return 3 if report.failed() else 0


def _platform(report: Report) -> None:
    if Path("/sys/fs/cgroup/cgroup.controllers").exists():
        report.ok("cgroup v2")
    else:
        report.fail("cgroup v2", "hybrid or v1 hierarchy detected")
    if os.name == "posix" and sys.platform == "linux":
        report.ok("linux", sys.platform)
    else:
        report.fail("linux", f"unsupported platform {sys.platform}")


def _bubblewrap(report: Report) -> None:
    path = shutil.which("bwrap")
    if not path:
        report.fail("bubblewrap", "bwrap not found in PATH")
        return
    version = _run([path, "--version"])
    text = (version.stdout if version else "") or ""
    report.ok("bubblewrap", text.strip() or "unknown version")
    help_out = _run([path, "--help"])
    help_text = (help_out.stdout if help_out else "") or ""
    if "--overlay-src" in help_text:
        report.ok("bubblewrap overlay", "unprivileged overlay supported")
    else:
        report.fail("bubblewrap overlay", "need bubblewrap >= 0.9 for --overlay-src")
    if "--disable-userns" in help_text:
        report.ok("bubblewrap --disable-userns")
    else:
        report.warn("bubblewrap --disable-userns", "nested user namespaces will be allowed")


def _systemd(report: Report) -> None:
    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        report.fail("systemd", "systemd-run/systemctl not found")
        return
    env = _run(["systemctl", "--user", "show-environment"])
    if env is None or env.returncode != 0:
        report.fail("systemd user manager", "cannot reach the --user manager")
        return
    report.ok("systemd user manager")
    help_out = _run(["systemd-run", "--help"])
    help_text = (help_out.stdout if help_out else "") or ""
    if "--expand-environment" in help_text:
        report.ok("systemd-run --expand-environment", "required to avoid $VAR mangling")
    else:
        report.fail(
            "systemd-run --expand-environment",
            "systemd is too old; agent commands containing $ would be expanded",
        )


def _userns(report: Report) -> None:
    try:
        value = int(Path("/proc/sys/user/max_user_namespaces").read_text().strip())
    except OSError:
        value = 0
    if value > 0:
        report.ok("user namespaces", f"max_user_namespaces={value}")
    else:
        report.fail("user namespaces", "unprivileged user namespaces are disabled")


def _delegation(report: Report) -> None:
    path = state.cgroup_root() / "cgroup.controllers"
    try:
        controllers = path.read_text().split()
    except OSError:
        report.fail("cgroup delegation", f"cannot read {path}")
        return
    missing = [name for name in ("cpu", "memory", "pids") if name not in controllers]
    if missing:
        report.fail("cgroup delegation", f"missing controllers: {', '.join(missing)}")
    else:
        report.ok("cgroup delegation", "cpu memory pids")


def _project_checks(report: Report, ctx) -> None:
    report.ok("project config", str(project.config_path(ctx.root)))
    try:
        project_id = state.read_project_id(ctx.root)
        report.ok("project id", project_id)
    except OpenJailError:
        report.warn("project id", "missing; it will be generated on first create")
    names = project.env_names(ctx.raw)
    if not names:
        report.warn("environments", "none declared")
    for name in names:
        try:
            cfg = config.resolve_env(
                ctx.raw, ctx.global_cfg, name, ctx.cfg_dir, ctx.root
            )
        except OpenJailError as exc:
            report.fail(f"env {name}", str(exc))
            continue
        workspace = (ctx.root / cfg.workspace).resolve()
        if workspace.is_dir() and workspace.is_relative_to(ctx.root.resolve()):
            report.ok(f"env {name}", f"workspace {workspace}")
        else:
            report.fail(f"env {name}", f"workspace {workspace} is missing or escapes the root")
        if cfg.network_mode == "open":
            report.warn(
                f"env {name} network",
                "open mode uses slirp NAT and runs as uid 0 inside",
            )
            for tool in ("slirp4netns", "unshare"):
                if shutil.which(tool) is None:
                    report.fail(f"env {name} {tool}", f"{tool} is not installed")
        for secret in cfg.secrets:
            path = Path(secret).expanduser()
            if path.exists():
                report.ok(f"env {name} secret", secret)
            else:
                report.fail(f"env {name} secret", f"{secret} does not exist")
    policy = ctx.global_cfg.policy
    report.warn(
        "secret policy",
        f"{len(policy.secrets_paths)} allowed path(s), secrets denied by default",
    )
    report.warn("disk quota", "no hard quota without root; soft accounting only")


def _security(report: Report, ctx) -> None:
    path = shutil.which("bwrap")
    if not path:
        report.fail("security probe", "bwrap not available")
        return
    try:
        fd = seccomp.write_fd("default")
    except OpenJailError as exc:
        report.fail("security probe seccomp", str(exc))
        return
    script = (
        "import ctypes, os, socket\n"
        "status = dict(line.split(':', 1) for line in open('/proc/self/status'))\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "ctypes.set_errno(0)\n"
        "libc.syscall(425, 0, 0)\n"
        "io_uring = ctypes.get_errno()\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 53), 1)\n"
        "    net = 'open'\n"
        "except OSError:\n"
        "    net = 'closed'\n"
        "print('uid=' + str(os.getuid()))\n"
        "print('cap=' + status['CapEff'].strip())\n"
        "print('nnp=' + status['NoNewPrivs'].strip())\n"
        "print('seccomp=' + status['Seccomp'].strip())\n"
        "print('filters=' + status.get('Seccomp_filters', '0').strip())\n"
        "print('io_uring=' + str(io_uring))\n"
        "print('kallsyms=' + str(len(open('/proc/kallsyms', 'rb').read(64))))\n"
        "print('run=' + str(len(os.listdir('/run'))))\n"
        "print('net=' + net)\n"
    )
    command = [
        path,
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
    ]
    command.extend(sandbox.proc_mask_args())
    command.extend(
        [
            "--dev",
            "/dev",
            "--tmpfs",
            "/run",
            "--size",
            "8388608",
            "--tmpfs",
            "/tmp",
            "--seccomp",
            str(fd),
            "--",
            "/usr/bin/python3",
            "-c",
            script,
        ]
    )
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, pass_fds=(fd,)
        )
    except OSError as exc:
        report.fail("security probe", str(exc))
        return
    finally:
        os.close(fd)
    if result.returncode != 0:
        report.fail("security probe", (result.stderr or "").strip() or "sandbox did not start")
        return
    values = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value

    def check(label: str, ok: bool, detail: str, *, warn_only: bool = False) -> None:
        if ok:
            report.ok(label, detail)
        elif warn_only:
            report.warn(label, detail)
        else:
            report.fail(label, detail)

    check("probe uid", values.get("uid") == str(os.getuid()), f"uid={values.get('uid')}")
    check(
        "probe capabilities",
        values.get("cap") == "0000000000000000",
        f"CapEff={values.get('cap')}",
    )
    check("probe no_new_privs", values.get("nnp") == "1", f"NoNewPrivs={values.get('nnp')}")
    check("probe /run", values.get("run") == "0", f"entries={values.get('run')}")
    check("probe network", values.get("net") == "closed", f"net={values.get('net')}")
    check("probe seccomp", values.get("seccomp") == "2", f"Seccomp={values.get('seccomp')}")
    filters = values.get("filters", "0")
    check(
        "probe seccomp filters",
        filters.isdigit() and int(filters) >= 1,
        f"filters={filters}",
    )
    check(
        "probe io_uring",
        values.get("io_uring") == "1",
        f"errno={values.get('io_uring')} (1 = EPERM)",
    )
    check(
        "probe /proc mask",
        values.get("kallsyms") == "0",
        f"kallsyms bytes={values.get('kallsyms')}",
    )
