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
import select
import shutil
import stat
import subprocess
import sys
import time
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
BRIDGE_FILE = Path(__file__).with_name("bridge.py")
PROXY_PORT = 3128
SLIRP_DNS = "10.0.2.3"
EGRESS_SOCKET = "/run/openjail/egress.sock"
BRIDGE_INSIDE = "/run/openjail/bridge.py"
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


def egress_socket_path(env: str) -> Path:
    """Short, private path: unix socket paths are limited to ~108 bytes."""
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or "/tmp")
    return base / f"openjail-{os.getuid()}" / f"egress-{os.getpid()}-{env}.sock"


def _ensure_socket_dir(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
        return
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
    ):
        raise RuntimeFailure(f"refusing to use {path}: not a private directory")
    os.chmod(path, 0o700)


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
    user_name = "root" if cfg.network_mode == "open" else pwd.getpwuid(os.getuid()).pw_name

    argv: list[str] = ["bwrap", "--unshare-all"]
    if cfg.network_mode == "open":
        # Explicitly unsafe: keep the host network namespace.
        argv.append("--share-net")
    argv.extend(
        [
            "--unshare-user",
            *(["--uid", "0", "--gid", "0", "--cap-drop", "ALL"]
              if cfg.network_mode == "open" else []),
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
            user_name,
            "--setenv",
            "LOGNAME",
            user_name,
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
    )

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
    if cfg.network_mode == "open":
        resolv = instance_root / "net" / "resolv.conf"
        argv.extend(["--ro-bind", str(resolv), "/etc/resolv.conf"])
        hosts = Path("/etc/hosts")
        if hosts.exists():
            argv.extend(["--ro-bind", str(hosts), str(hosts)])
    openssl_cnf = Path("/etc/ssl/openssl.cnf")
    if openssl_cnf.exists():
        argv.extend(["--ro-bind", str(openssl_cnf), str(openssl_cnf)])

    for path in cfg.secrets:
        source = Path(path).expanduser().resolve()
        blob = instance_root / "secrets" / secret_blob_name(source)
        destination = secret_destination(source)
        argv.extend(["--ro-bind", str(blob), destination])

    proxy = cfg.network_mode == "proxy"
    python: str | None = None
    if proxy:
        python = shutil.which("python3")
        if python is None:
            raise RuntimeFailure("network.mode=proxy needs python3 on the host")
        proxy_url = f"http://127.0.0.1:{PROXY_PORT}"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            argv.extend(["--setenv", name, proxy_url])
        for name in ("http_proxy", "https_proxy", "all_proxy"):
            argv.extend(["--setenv", name, proxy_url])
        for name in ("NO_PROXY", "no_proxy"):
            argv.extend(["--setenv", name, "localhost,127.0.0.1"])
        argv.extend(["--ro-bind", str(BRIDGE_FILE), BRIDGE_INSIDE])
        argv.extend(
            ["--bind", str(egress_socket_path(cfg.name)), EGRESS_SOCKET]
        )

    argv.extend(
        [
            "--chdir",
            inside_cwd,
            "--new-session",
            "--die-with-parent",
            "--",
        ]
    )
    if not command:
        command = ["/bin/sh", "-i"]
    if proxy:
        command = [
            python or "python3",
            BRIDGE_INSIDE,
            "--port",
            str(PROXY_PORT),
            "--socket",
            EGRESS_SOCKET,
            "--",
            *command,
        ]
    argv.extend(command)
    return argv


def _close(fd: int) -> int:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
    return -1


def _systemd_prefix(project_id: str, cfg: EnvConfig) -> list[str]:
    unit = f"openjail-{project_id[:8]}-{cfg.name}-{os.getpid()}.scope"
    return [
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


def _rlimit_prefix(cfg: EnvConfig) -> list[str]:
    # LimitNOFILE and RLIMIT_CORE are exec properties: a scope cannot carry
    # them, so apply the rlimits to the sandbox process instead.
    limits = ["--core=0:0"]
    if cfg.resources.nofile:
        limits.append(f"--nofile={cfg.resources.nofile}")
    if shutil.which("prlimit"):
        return ["prlimit", *limits, "--"]
    return [
        "sh",
        "-c",
        f"ulimit -n {cfg.resources.nofile} 2>/dev/null; "
        'ulimit -c 0 2>/dev/null; exec "$@"',
        "sh",
    ]


def _run_scope(
    project_id: str, cfg: EnvConfig, bwrap_argv: list[str], seccomp_fd: int | None
) -> int:
    command = [*_systemd_prefix(project_id, cfg), *_rlimit_prefix(cfg), *bwrap_argv]
    try:
        completed = subprocess.run(
            command, pass_fds=(seccomp_fd,) if seccomp_fd is not None else ()
        )
    except FileNotFoundError:
        raise RuntimeFailure("systemd-run is missing") from None
    return completed.returncode


def _run_open(
    project_id: str, cfg: EnvConfig, bwrap_argv: list[str], seccomp_fd: int | None
) -> int:
    slirp = shutil.which("slirp4netns")
    unshare = shutil.which("unshare")
    if slirp is None or unshare is None:
        raise RuntimeFailure(
            "network.mode=open needs slirp4netns and unshare (util-linux)"
        )

    pid_r, pid_w = os.pipe()
    go_r, go_w = os.pipe()
    ready_r, ready_w = os.pipe()
    exit_r, exit_w = os.pipe()
    script = f'echo $$ >&{pid_w}\nread -r _ <&{go_r} || exit 1\nexec "$@"\n'
    command = [
        *_systemd_prefix(project_id, cfg),
        *_rlimit_prefix(cfg),
        unshare,
        "-Un",
        "--map-root-user",
        "--fork",
        "--kill-child",
        "sh",
        "-c",
        script,
        "sh",
        *bwrap_argv,
    ]
    pass_fds = [pid_w, go_r]
    if seccomp_fd is not None:
        pass_fds.append(seccomp_fd)

    process: subprocess.Popen | None = None
    slirp_process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(command, pass_fds=tuple(pass_fds))
        pid_w = _close(pid_w)
        go_r = _close(go_r)

        readable, _, _ = select.select([pid_r], [], [], 5)
        if not readable:
            raise RuntimeFailure("timed out waiting for the network namespace")
        raw = os.read(pid_r, 64)
        if not raw:
            raise RuntimeFailure("the network wrapper exited before reporting its pid")
        try:
            outer_pid = int(raw.decode("ascii").strip())
        except ValueError:
            raise RuntimeFailure(f"unexpected network wrapper output: {raw!r}") from None

        slirp_command = [
            slirp,
            "-c",
            "--disable-host-loopback",
            "--mtu=65520",
            "--netns-type=path",
            f"/proc/{outer_pid}/ns/net",
            f"--userns-path=/proc/{outer_pid}/ns/user",
            f"--ready-fd={ready_w}",
            f"--exit-fd={exit_r}",
            "tap0",
        ]
        slirp_process = subprocess.Popen(
            slirp_command,
            pass_fds=(ready_w, exit_r),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_w = _close(ready_w)
        exit_r = _close(exit_r)

        readable, _, _ = select.select([ready_r], [], [], 5)
        if not readable or not os.read(ready_r, 1):
            detail = (
                slirp_process.stderr.read() if slirp_process.stderr is not None else ""
            )
            raise RuntimeFailure(f"slirp4netns failed to start: {detail.strip()}")

        os.write(go_w, b"go\n")
        go_w = _close(go_w)
        return process.wait()
    finally:
        pid_w = _close(pid_w)
        go_r = _close(go_r)
        go_w = _close(go_w)
        ready_w = _close(ready_w)
        exit_r = _close(exit_r)
        exit_w = _close(exit_w)
        if slirp_process is not None:
            try:
                slirp_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                slirp_process.kill()
                slirp_process.wait()
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        pid_r = _close(pid_r)
        ready_r = _close(ready_r)


def launch(project_id: str, cfg: EnvConfig, argv: list[str]) -> int:
    bwrap_argv = list(argv)
    seccomp_fd: int | None = None
    if cfg.security_seccomp != "off":
        seccomp_fd = seccomp.write_fd(cfg.security_seccomp)
        bwrap_argv[1:1] = ["--seccomp", str(seccomp_fd)]

    proxy_process: subprocess.Popen[str] | None = None
    socket_path: Path | None = None
    try:
        if cfg.network_mode == "proxy":
            env_root = state.env_dir(project_id, cfg.name)
            net_dir = state.ensure_dir(env_root / "net")
            socket_path = egress_socket_path(cfg.name)
            _ensure_socket_dir(socket_path.parent)
            arguments = [
                sys.executable,
                "-m",
                "openjail.egress",
                "--socket",
                str(socket_path),
                "--label",
                cfg.name,
                "--log",
                str(net_dir / "egress.log"),
                "--parent-pid",
                str(os.getpid()),
            ]
            for pattern in cfg.network_allow:
                arguments.extend(["--allow", pattern])
            for port in cfg.network_ports:
                arguments.extend(["--port", str(port)])
            if cfg.network_allow_private:
                arguments.append("--allow-private")
            proxy_process = subprocess.Popen(
                arguments,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 5
            while not socket_path.exists():
                if proxy_process.poll() is not None:
                    detail = (
                        proxy_process.stderr.read()
                        if proxy_process.stderr is not None
                        else ""
                    )
                    raise RuntimeFailure(
                        f"egress proxy failed to start: {detail.strip()}"
                    )
                if time.monotonic() > deadline:
                    proxy_process.terminate()
                    raise RuntimeFailure(
                        "egress proxy did not create its socket in time"
                    )
                time.sleep(0.02)

        if cfg.network_mode == "open":
            return _run_open(project_id, cfg, bwrap_argv, seccomp_fd)
        return _run_scope(project_id, cfg, bwrap_argv, seccomp_fd)
    finally:
        if seccomp_fd is not None:
            os.close(seccomp_fd)
        if proxy_process is not None:
            proxy_process.terminate()
            try:
                proxy_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proxy_process.kill()
                proxy_process.wait()
        if socket_path is not None:
            socket_path.unlink(missing_ok=True)


def is_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()
