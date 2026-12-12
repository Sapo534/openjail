# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import shutil
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import ConfigError, NotFound

ID_RE = re.compile(r"^[0-9a-f]{20}$")
ENV_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,31}$")


def data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "openjail"


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "openjail"


def instance_dir(project_id: str) -> Path:
    if not ID_RE.match(project_id):
        raise ConfigError(f"invalid project id {project_id!r}")
    return data_dir() / "instances" / project_id


def env_dir(project_id: str, env: str) -> Path:
    if not ENV_RE.match(env):
        raise ConfigError(f"invalid environment name {env!r}")
    return instance_dir(project_id) / "envs" / env


def slice_name(project_id: str, env: str) -> str:
    return f"openjail-{project_id[:8]}-{env}.slice"


def session_slice_name(project_id: str) -> str:
    return f"openjail-{project_id[:8]}.slice"


def cgroup_root() -> Path:
    uid = os.getuid()
    return Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service")


def slice_cgroup(project_id: str, env: str) -> Path:
    return cgroup_root() / "openjail.slice" / session_slice_name(project_id) / slice_name(
        project_id, env
    )


def ensure_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    return path


def atomic_write(path: Path, data: str, mode: int = 0o600) -> None:
    ensure_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_text(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_json(path: Path, payload: dict) -> None:
    atomic_write(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        raise NotFound(f"missing state file {path}") from None
    except json.JSONDecodeError as exc:
        raise ConfigError(f"corrupt state file {path}: {exc}") from None


def write_meta(project_id: str, env: str, payload: dict) -> None:
    env_root = ensure_dir(env_dir(project_id, env))
    write_json(env_root / "meta.json", payload)


def read_meta(project_id: str, env: str) -> dict | None:
    path = env_dir(project_id, env) / "meta.json"
    if not path.exists():
        return None
    return read_json(path)


def env_exists(project_id: str, env: str) -> bool:
    # A partial create/destroy can leave the directory without meta.json;
    # treat any existing directory as state that must be cleaned up.
    return env_dir(project_id, env).is_dir()


@contextmanager
def instance_lock(project_id: str, env: str) -> Iterator[None]:
    """Exclusive lock for create/apply/destroy of one environment."""
    root = ensure_dir(env_dir(project_id, env))
    lock_path = root / ".lock"
    with open(lock_path, "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _make_removable(path: Path) -> None:
    """overlayfs marks its work directory 000; chmod before descending."""
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    try:
        entries = list(os.scandir(path))
    except OSError:
        return
    for entry in entries:
        if entry.is_dir(follow_symlinks=False):
            _make_removable(Path(entry.path))


def remove_tree(path: Path) -> None:
    """Remove a tree that may contain overlayfs directories with mode 000."""
    if path.is_symlink():
        raise ConfigError(f"refusing to remove symlink {path}")
    if path.exists():
        _make_removable(path)
        shutil.rmtree(path)


def rm_env_dir(project_id: str, env: str) -> None:
    target = env_dir(project_id, env)
    root = data_dir() / "instances" / project_id / "envs"
    if target.is_symlink():
        raise ConfigError(f"refusing to remove symlink {target}")
    if target.parent != root:
        raise ConfigError(f"refusing to remove unexpected path {target}")
    remove_tree(target)


def disk_usage(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for entry in os.scandir(path):
        try:
            if entry.is_file(follow_symlinks=False):
                total += entry.stat(follow_symlinks=False).st_size
            elif entry.is_dir(follow_symlinks=False):
                total += disk_usage(Path(entry.path))
        except OSError:
            continue
    return total


def new_project_id() -> str:
    return secrets.token_hex(10)


def read_project_id(root: Path) -> str:
    path = root / ".openjail" / ".openjail-id"
    try:
        value = path.read_text().strip()
    except FileNotFoundError:
        raise NotFound(
            f"{path} is missing; run `openjail create` to generate it (or delete it to fork)"
        ) from None
    if not ID_RE.match(value):
        raise ConfigError(f"invalid project id in {path}")
    return value


def ensure_project_id(root: Path) -> str:
    path = root / ".openjail" / ".openjail-id"
    if path.exists():
        return read_project_id(root)
    value = new_project_id()
    atomic_write(path, value + "\n")
    return value


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
