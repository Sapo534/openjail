# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the bubblewrap command line.

Every flag here is load-bearing. See docs/limitations.md for what this does and
does not protect against, and docs/m0-findings.md for the measurements.
"""

from __future__ import annotations

import hashlib
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

from . import seccomp, state
from .config import EnvConfig
from .errors import ConfigError, RuntimeFailure

HOME_INSIDE = "/home/agent"
ETC_FILES = (
    "passwd",
    "group",
    "nsswitch.conf",
    "ld.so.cache",
    "localtime",
    "os-release",
)
ETC_DIRS = ("/etc/ssl/certs", "/etc/ca-certificates")
TERM_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
# procfs is mounted nodev, so /dev/null cannot be bound over /proc files;
# bind an empty regular file instead.
EMPTY_FILE = Path(__file__).with_name("empty")
PROC_MASKS = (
    "/proc/kcore",
    "/proc/keys",
    "/proc/kallsyms",
    "/proc/sysrq-trigger",
    "/proc/timer_list",
    "/proc/sched_debug",
)


def secret_blob_name(path: Path) -> str:
    digest = hashlib.sha256(str(path).encode()).hexdigest()[:12]
    return f"{digest}-{path.name}"


def secret_destination(path: Path) -> str:
    """Map a host secret into the jail: under $HOME -> under /home/agent."""
    try:
        relative = path.relative_to(Path.home().resolve())
    except ValueError:
        return str(path)
    return f"{HOME_INSIDE}/{relative.as_posix()}"


def copy_secrets(cfg: EnvConfig, env_root: Path) -> list[tuple[Path, Path]]:
    """Copy allowed secrets into the instance and return (blob, destination)."""
    if not cfg.secrets:
        return []
    secrets_dir = state.ensure_dir(env_root / "secrets")
    pairs: list[tuple[Path, Path]] = []
    for raw in cfg.secrets:
        source = Path(raw).expanduser().resolve()
        if not source.exists():
            raise ConfigError(f"secret {raw} does not exist")
        if not source.is_file():
            raise ConfigError(f"secret {raw} is not a regular file")
        blob = secrets_dir / secret_blob_name(source)
        data = source.read_bytes()
        tmp = blob.with_name(f".{blob.name}.tmp-{os.getpid()}")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, blob)
        pairs.append((blob, Path(secret_destination(source))))
    return pairs


def _term() -> str:
    value = os.environ.get("TERM", "")
    return value if TERM_RE.match(value) else "dumb"


def proc_mask_args() -> list[str]:
    """Mask kernel-internal /proc files that exist on this kernel."""
    if not EMPTY_FILE.exists():
        raise RuntimeFailure(f"missing package data file {EMPTY_FILE}")
    args: list[str] = []
    for path in PROC_MASKS:
        if Path(path).exists():
            args.extend(["--ro-bind", str(EMPTY_FILE), path])
    return args


def _check_workspace(cfg: EnvConfig, project_root: Path) -> Path:
    workspace = (project_root / cfg.workspace).resolve()
    if not workspace.exists():
        raise ConfigError(f"workspace {workspace} does not exist")
    if not workspace.is_dir():
        raise ConfigError(f"workspace {workspace} is not a directory")
    if not workspace.is_relative_to(project_root.resolve()):
        raise ConfigError(f"workspace {workspace} escapes the project root")
    return workspace


def build_argv(
    cfg: EnvConfig,
    *,
    project_root: Path,
    instance_root: Path,
    cwd: Path,
    command: list[str],
) -> list[str]:
    workspace = _check_workspace(cfg, project_root)
    try:
        relative_cwd = cwd.resolve().relative_to(workspace)
    except ValueError:
        relative_cwd = Path(".")
    inside_cwd = str(workspace / relative_cwd)
    jail_home = instance_root / "home"

    argv: list[str] = [
        "bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
        "--setenv",
        "HOME",
        HOME_INSIDE,
        "--setenv",
        "TERM",
        _term(),
        "--setenv",
        "USER",
        pwd.getpwuid(os.getuid()).pw_name,
        "--setenv",
        "LOGNAME",
        pwd.getpwuid(os.getuid()).pw_name,
        "--setenv",
        "SHELL",
        "/bin/sh",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "OPENJAIL_JAIL",
        "1",
        "--hostname",
        f"openjail-{cfg.name}",
        "--proc",
        "/proc",
        *proc_mask_args(),
        "--dev",
        "/dev",
        "--tmpfs",
        "/run",
        "--size",
        str(cfg.resources.tmp_size),
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/home",
        "--bind",
        str(jail_home),
        HOME_INSIDE,
    ]

    for key, value in cfg.vars.items():
        argv.extend(["--setenv", key, value])

    if cfg.workspace_mode == "ro":
        argv.extend(["--ro-bind", str(workspace), str(workspace)])
    else:
        argv.extend(["--bind", str(workspace), str(workspace)])

    git_dir = workspace / ".git"
    if cfg.git == "ro" and git_dir.exists():
        argv.extend(["--ro-bind", str(git_dir), str(git_dir)])
    elif cfg.git == "unmounted" and git_dir.exists():
        if git_dir.is_dir():
            argv.extend(["--tmpfs", str(git_dir)])
        else:
            argv.extend(["--ro-bind", "/dev/null", str(git_dir)])

    if cfg.usr == "ro":
        argv.extend(["--ro-bind", "/usr", "/usr"])
    elif cfg.usr == "ephemeral":
        argv.extend(["--overlay-src", "/usr", "--tmp-overlay", "/usr"])
    else:  # persistent
        argv.extend(
            [
                "--overlay-src",
                "/usr",
                "--overlay",
                str(instance_root / "usr-rw"),
                str(instance_root / "usr-work"),
                "/usr",
            ]
        )

    argv.extend(
        [
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
        ]
    )

    for name in ETC_FILES:
        path = Path("/etc") / name
        if path.exists():
            argv.extend(["--ro-bind", str(path), str(path)])
    for directory in ETC_DIRS:
        path = Path(directory)
        if path.is_dir():
            argv.extend(["--ro-bind", str(path), str(path)])
    openssl_cnf = Path("/etc/ssl/openssl.cnf")
    if openssl_cnf.exists():
        argv.extend(["--ro-bind", str(openssl_cnf), str(openssl_cnf)])

    for path in cfg.secrets:
        source = Path(path).expanduser().resolve()
        blob = instance_root / "secrets" / secret_blob_name(source)
        destination = secret_destination(source)
        argv.extend(["--ro-bind", str(blob), destination])

    argv.extend(
        [
            "--chdir",
            inside_cwd,
            "--new-session",
            "--die-with-parent",
            "--",
        ]
    )
    argv.extend(command or ["/bin/sh", "-i"])
    return argv


def launch(project_id: str, cfg: EnvConfig, argv: list[str]) -> int:
    if cfg.network_mode == "proxy":
        raise RuntimeFailure(
            "network.mode=proxy is enforced by policy but not wired to sessions "
            "yet (M4b)"
        )
    unit = f"openjail-{project_id[:8]}-{cfg.name}-{os.getpid()}.scope"
    bwrap_argv = list(argv)
    seccomp_fd: int | None = None
    if cfg.security_seccomp != "off":
        seccomp_fd = seccomp.write_fd(cfg.security_seccomp)
        bwrap_argv[1:1] = ["--seccomp", str(seccomp_fd)]

    command = [
        "systemd-run",
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--expand-environment=no",
        f"--slice={state.slice_name(project_id, cfg.name)}",
        f"--unit={unit}",
        "--",
    ]
    # LimitNOFILE and RLIMIT_CORE are exec properties: a scope cannot carry
    # them, so apply the rlimits to the sandbox process instead.
    limits = ["--core=0:0"]
    if cfg.resources.nofile:
        limits.append(f"--nofile={cfg.resources.nofile}")
    if shutil.which("prlimit"):
        command.extend(["prlimit", *limits, "--"])
    else:
        command.extend(
            [
                "sh",
                "-c",
                f"ulimit -n {cfg.resources.nofile} 2>/dev/null; "
                'ulimit -c 0 2>/dev/null; exec "$@"',
                "sh",
            ]
        )
    command.extend(bwrap_argv)
    try:
        completed = subprocess.run(
            command, pass_fds=(seccomp_fd,) if seccomp_fd is not None else ()
        )
    except FileNotFoundError:
        raise RuntimeFailure("systemd-run is missing") from None
    finally:
        if seccomp_fd is not None:
            os.close(seccomp_fd)
    return completed.returncode


def is_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()
