# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import fcntl
import tomllib
from pathlib import Path

from .errors import AlreadyExists, ConfigError, NotFound

PROJECT_DIR = ".openjail"
CONFIG_NAME = "config.toml"
ID_NAME = ".openjail-id"
GITIGNORE_NAME = ".gitignore"

GITIGNORE_BODY = "*\n!.gitignore\n!config.toml\n"

CONFIG_TEMPLATE = """\
# OpenJail project configuration.
# Everything here is committed; secrets and runtime state are not.
version = 1

[defaults]
profile = "{profile}"
"""


def find_project(start: Path) -> Path | None:
    current = start.resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        if (candidate / PROJECT_DIR / CONFIG_NAME).exists():
            return candidate
    return None


def require_project(start: Path) -> Path:
    root = find_project(start)
    if root is None:
        raise NotFound(
            "not inside an OpenJail project; run `openjail init` first "
            "(or pass -C <path>)"
        )
    return root


def load_toml(path: Path) -> dict:
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except FileNotFoundError:
        raise NotFound(f"missing config file {path}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from None


def config_path(root: Path) -> Path:
    return root / PROJECT_DIR / CONFIG_NAME


def load_project(root: Path) -> dict:
    raw = load_toml(config_path(root))
    if not isinstance(raw, dict):
        raise ConfigError(f"{config_path(root)}: top level must be a table")
    version = raw.get("version")
    if version != 1:
        raise ConfigError(
            f"{config_path(root)}: unsupported version {version!r} (expected 1)"
        )
    unknown = set(raw) - {"version", "defaults", "env"}
    if unknown:
        raise ConfigError(
            f"{config_path(root)}: unknown key(s): {', '.join(sorted(unknown))}"
        )
    return raw


def init_project(root: Path, profile: str, env_name: str | None) -> Path:
    project_dir = root / PROJECT_DIR
    if project_dir.exists():
        raise AlreadyExists(f"{project_dir} already exists")
    from .state import atomic_write, new_project_id

    project_dir.mkdir(parents=True, mode=0o700)
    body = CONFIG_TEMPLATE.format(profile=profile)
    if env_name:
        body += f'\n[env.{env_name}]\nprofile = "{profile}"\n'
    atomic_write(project_dir / CONFIG_NAME, body, mode=0o644)
    atomic_write(project_dir / GITIGNORE_NAME, GITIGNORE_BODY, mode=0o644)
    atomic_write(project_dir / ID_NAME, new_project_id() + "\n")
    return project_dir


def append_env(root: Path, name: str, profile: str) -> str:
    """Append a minimal [env.<name>] table. Returns the text that was added."""
    path = config_path(root)
    block = f'\n[env.{name}]\nprofile = "{profile}"\n'
    with open(path, "r+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            text = handle.read()
            if f"[env.{name}]" in text:
                raise AlreadyExists(f"[env.{name}] already exists in {path}")
            if not text.endswith("\n"):
                text += "\n"
                handle.seek(0)
                handle.truncate()
                handle.write(text)
            handle.seek(0, 2)
            handle.write(block)
            handle.flush()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    return block


def env_names(raw: dict) -> list[str]:
    envs = raw.get("env", {})
    if not isinstance(envs, dict):
        raise ConfigError("[env] must be a table")
    return sorted(envs)
