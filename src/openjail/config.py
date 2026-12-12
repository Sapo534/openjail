# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import egress
from .errors import ConfigError, NotFound, PolicyError

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,31}$")
PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SIZE_RE = re.compile(r"^(\d+)\s*([kmgt])?i?b?$", re.IGNORECASE)
CPU_RE = re.compile(r"^(\d{1,4})%$")
VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

GIB = 1024**3
MIB = 1024**2

USR_MODES = ("ro", "ephemeral", "persistent")
GIT_MODES = ("ro", "rw", "unmounted")
WORKSPACE_MODES = ("rw", "ro")
RESERVED_VARS = frozenset({"HOME", "OPENJAIL_JAIL"})

# Keys accepted in a project file / profile file.
ENV_KEYS = {
    "profile",
    "workspace",
    "workspace_mode",
    "usr",
    "git",
    "resources",
    "storage",
    "network",
    "secrets",
    "security",
    "vars",
}
RESOURCE_KEYS = {
    "cpu_quota",
    "memory_max",
    "memory_high",
    "swap_max",
    "tasks_max",
    "nofile",
    "tmp_size",
}
PROFILE_KEYS = ENV_KEYS
GLOBAL_KEYS = {"version", "defaults", "policy"}
POLICY_KEYS = {
    "network_modes",
    "allow_seccomp_off",
    "egress_allow",
    "allow_open_network",
    "allow_writable_usr",
    "allow_persistent_usr",
    "max_memory",
    "max_high",
    "max_tasks",
    "max_cpu_quota",
    "max_tmp_size",
    "secrets_paths",
}

DEFAULTS: dict[str, Any] = {
    "workspace": ".",
    "workspace_mode": "rw",
    "usr": "ro",
    "git": "rw",
    "resources": {
        "cpu_quota": "200%",
        "memory_max": "2G",
        "memory_high": "1536M",
        "swap_max": "0",
        "tasks_max": 256,
        "nofile": 4096,
        "tmp_size": "128M",
    },
    "storage": {"soft_max": "10G"},
    "network": {
        "mode": "off",
        "allow": [],
        "ports": [443, 80],
        "allow_private": False,
    },
    "secrets": {"allow": []},
    "security": {"seccomp": "default"},
    "vars": {},
}


@dataclass(frozen=True)
class Resources:
    cpu_quota: int  # percent, 100 == one core
    memory_max: int  # bytes
    memory_high: int
    swap_max: int
    tasks_max: int
    nofile: int
    tmp_size: int


@dataclass(frozen=True)
class EnvConfig:
    name: str
    profile: str
    workspace: str
    workspace_mode: str
    usr: str
    git: str
    resources: Resources
    storage_soft_max: int
    network_mode: str
    network_allow: tuple[str, ...]
    network_ports: tuple[int, ...]
    network_allow_private: bool
    security_seccomp: str
    secrets: tuple[str, ...]
    vars: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "profile": self.profile,
            "workspace": self.workspace,
            "workspace_mode": self.workspace_mode,
            "usr": self.usr,
            "git": self.git,
            "resources": {
                "cpu_quota": self.resources.cpu_quota,
                "memory_max": self.resources.memory_max,
                "memory_high": self.resources.memory_high,
                "swap_max": self.resources.swap_max,
                "tasks_max": self.resources.tasks_max,
                "nofile": self.resources.nofile,
                "tmp_size": self.resources.tmp_size,
            },
            "storage_soft_max": self.storage_soft_max,
            "network_mode": self.network_mode,
            "network_allow": list(self.network_allow),
            "network_ports": list(self.network_ports),
            "network_allow_private": self.network_allow_private,
            "security_seccomp": self.security_seccomp,
            "secrets": list(self.secrets),
            "vars": dict(self.vars),
        }


@dataclass(frozen=True)
class Policy:
    network_modes: tuple[str, ...]
    allow_writable_usr: bool
    allow_persistent_usr: bool
    max_memory: int
    max_high: int
    max_tasks: int
    max_cpu_quota: int
    max_tmp_size: int
    secrets_paths: tuple[str, ...]
    allow_seccomp_off: bool
    egress_allow: tuple[str, ...]
    allow_open_network: bool


@dataclass(frozen=True)
class GlobalConfig:
    default_profile: str
    policy: Policy


DEFAULT_POLICY = Policy(
    network_modes=("off",),
    allow_writable_usr=True,
    allow_persistent_usr=True,
    max_memory=16 * GIB,
    max_high=16 * GIB,
    max_tasks=2048,
    max_cpu_quota=800,
    max_tmp_size=2 * GIB,
    secrets_paths=(),
    allow_seccomp_off=False,
    egress_allow=(),
    allow_open_network=False,
)
DEFAULT_GLOBAL = GlobalConfig(default_profile="opencode", policy=DEFAULT_POLICY)


def parse_size(value: Any, *, where: str = "size") -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 0:
            raise ConfigError(f"{where}: must not be negative")
        return value
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected a size string like '6G'")
    match = SIZE_RE.match(value.strip())
    if not match:
        raise ConfigError(f"{where}: invalid size {value!r}")
    number, unit = int(match.group(1)), (match.group(2) or "").lower()
    factor = {"": 1, "k": 1024, "m": MIB, "g": GIB, "t": GIB * 1024}[unit]
    return number * factor


def parse_cpu(value: Any, *, where: str = "cpu_quota") -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        if value <= 0:
            raise ConfigError(f"{where}: must be positive")
        return value
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected a percentage like '400%'")
    match = CPU_RE.match(value.strip())
    if not match:
        raise ConfigError(f"{where}: invalid cpu quota {value!r}")
    percent = int(match.group(1))
    if percent <= 0:
        raise ConfigError(f"{where}: must be positive")
    return percent


def format_bytes(value: int) -> str:
    if value <= 0:
        return "0"
    for unit, factor in (("T", GIB * 1024), ("G", GIB), ("M", MIB), ("K", 1024)):
        if value % factor == 0:
            return f"{value // factor}{unit}"
    return str(value)


def _check_keys(table: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(table) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s): {', '.join(sorted(unknown))}")


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _fill_defaults(value: dict[str, Any], defaults: dict[str, Any]) -> dict[str, Any]:
    result = dict(value)
    for key, default in defaults.items():
        if key not in result:
            result[key] = default
        elif isinstance(default, dict) and isinstance(result[key], dict):
            result[key] = _fill_defaults(result[key], default)
    return result


def load_global(config_dir: Path) -> GlobalConfig:
    """Load ~/.config/openjail/config.toml (missing file means defaults)."""
    path = config_dir / "config.toml"
    if not path.exists():
        return DEFAULT_GLOBAL

    from .project import load_toml  # local import to avoid a cycle

    raw = load_toml(path)
    _check_keys(raw, GLOBAL_KEYS, str(path))
    defaults = raw.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ConfigError(f"{path}: [defaults] must be a table")
    _check_keys(defaults, {"profile"}, f"{path} [defaults]")

    profile = defaults.get("profile", DEFAULT_GLOBAL.default_profile)
    if not isinstance(profile, str) or not PROFILE_RE.match(profile):
        raise ConfigError(f"{path}: invalid profile name {profile!r}")

    policy_raw = raw.get("policy", {})
    if not isinstance(policy_raw, dict):
        raise ConfigError(f"{path}: [policy] must be a table")
    _check_keys(policy_raw, POLICY_KEYS, f"{path} [policy]")

    base = DEFAULT_POLICY
    policy = Policy(
        network_modes=tuple(policy_raw.get("network_modes", base.network_modes)),
        allow_writable_usr=bool(policy_raw.get("allow_writable_usr", base.allow_writable_usr)),
        allow_persistent_usr=bool(
            policy_raw.get("allow_persistent_usr", base.allow_persistent_usr)
        ),
        max_memory=parse_size(
            policy_raw.get("max_memory", base.max_memory), where="policy.max_memory"
        ),
        max_high=parse_size(policy_raw.get("max_high", base.max_high), where="policy.max_high"),
        max_tasks=int(policy_raw.get("max_tasks", base.max_tasks)),
        max_cpu_quota=parse_cpu(
            policy_raw.get("max_cpu_quota", base.max_cpu_quota), where="policy.max_cpu_quota"
        ),
        max_tmp_size=parse_size(
            policy_raw.get("max_tmp_size", base.max_tmp_size), where="policy.max_tmp_size"
        ),
        secrets_paths=tuple(str(p) for p in policy_raw.get("secrets_paths", base.secrets_paths)),
        allow_seccomp_off=bool(
            policy_raw.get("allow_seccomp_off", base.allow_seccomp_off)
        ),
        egress_allow=_parse_egress_allow(
            policy_raw.get("egress_allow", base.egress_allow), path
        ),
        allow_open_network=bool(
            policy_raw.get("allow_open_network", base.allow_open_network)
        ),
    )
    return GlobalConfig(default_profile=profile, policy=policy)



def _parse_egress_allow(raw: object, path: Path) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)) or not all(isinstance(p, str) for p in raw):
        raise ConfigError(f"{path}: policy.egress_allow must be a list of strings")
    normalized: list[str] = []
    for pattern in raw:
        try:
            rule = egress.parse_rule(pattern)
        except egress.EgressError as exc:
            raise ConfigError(f"{path}: policy.egress_allow: {exc}") from None
        normalized.append(f"*.{rule.host}" if rule.wildcard else rule.host)
    return tuple(normalized)

def load_profile(name: str, config_dir: Path) -> dict[str, Any]:
    if not PROFILE_RE.match(name):
        raise ConfigError(f"invalid profile name {name!r}")
    from .project import load_toml

    user_path = config_dir / "profiles" / f"{name}.toml"
    if user_path.exists():
        raw = load_toml(user_path)
        _check_keys(raw, PROFILE_KEYS, str(user_path))
        return raw

    from importlib import resources

    try:
        text = resources.files("openjail").joinpath("profiles", f"{name}.toml").read_text()
    except (FileNotFoundError, ModuleNotFoundError):
        raise ConfigError(f"unknown profile {name!r} (looked in {config_dir}/profiles)") from None
    import tomllib

    raw = tomllib.loads(text)
    _check_keys(raw, PROFILE_KEYS, f"builtin profile {name}")
    return raw


def resolve_env(
    project_raw: dict[str, Any],
    global_cfg: GlobalConfig,
    name: str,
    config_dir: Path,
    project_root: Path,
) -> EnvConfig:
    if not NAME_RE.match(name):
        raise ConfigError(
            f"invalid environment name {name!r}: use lowercase letters, digits and "
            "underscores (no dashes, they create extra systemd slice levels)"
        )
    envs = project_raw.get("env", {})
    if not isinstance(envs, dict):
        raise ConfigError("[env] must be a table")
    if name not in envs:
        raise NotFound(f"environment {name!r} is not declared in .openjail/config.toml")
    env_raw = envs[name]
    if not isinstance(env_raw, dict):
        raise ConfigError(f"[env.{name}] must be a table")
    _check_keys(env_raw, ENV_KEYS, f"[env.{name}]")

    project_defaults = project_raw.get("defaults", {})
    if not isinstance(project_defaults, dict):
        raise ConfigError("[defaults] must be a table")
    _check_keys(project_defaults, {"profile"}, "[defaults]")

    profile_name = (
        env_raw.get("profile")
        or project_defaults.get("profile")
        or global_cfg.default_profile
    )
    if not isinstance(profile_name, str):
        raise ConfigError(f"[env.{name}].profile must be a string")

    profile = load_profile(profile_name, config_dir)
    merged = _deep_merge(profile, {k: v for k, v in env_raw.items() if k != "profile"})
    merged = _fill_defaults(merged, DEFAULTS)

    resources_raw = merged["resources"]
    if not isinstance(resources_raw, dict):
        raise ConfigError(f"[env.{name}.resources] must be a table")
    _check_keys(resources_raw, RESOURCE_KEYS, f"[env.{name}.resources]")

    resources = Resources(
        cpu_quota=parse_cpu(resources_raw["cpu_quota"], where=f"[env.{name}] cpu_quota"),
        memory_max=parse_size(resources_raw["memory_max"], where=f"[env.{name}] memory_max"),
        memory_high=parse_size(resources_raw["memory_high"], where=f"[env.{name}] memory_high"),
        swap_max=parse_size(resources_raw["swap_max"], where=f"[env.{name}] swap_max"),
        tasks_max=int(resources_raw["tasks_max"]),
        nofile=int(resources_raw["nofile"]),
        tmp_size=parse_size(resources_raw["tmp_size"], where=f"[env.{name}] tmp_size"),
    )
    if resources.memory_high > resources.memory_max:
        raise ConfigError(
            f"[env.{name}]: memory_high ({format_bytes(resources.memory_high)}) "
            f"must not exceed memory_max ({format_bytes(resources.memory_max)})"
        )
    if resources.tasks_max < 16:
        raise ConfigError(f"[env.{name}]: tasks_max must be at least 16")

    storage_raw = merged["storage"]
    if not isinstance(storage_raw, dict):
        raise ConfigError(f"[env.{name}.storage] must be a table")
    _check_keys(storage_raw, {"soft_max"}, f"[env.{name}.storage]")
    soft_max = parse_size(storage_raw["soft_max"], where=f"[env.{name}] soft_max")

    network_raw = merged["network"]
    if not isinstance(network_raw, dict):
        raise ConfigError(f"[env.{name}.network] must be a table")
    _check_keys(
        network_raw, {"mode", "allow", "ports", "allow_private"}, f"[env.{name}.network]"
    )
    network_mode = network_raw.get("mode", "off")
    if network_mode not in ("off", "proxy", "open"):
        raise ConfigError(
            f"[env.{name}]: invalid network mode {network_mode!r} "
            "(off | proxy | open)"
        )
    allow_raw = network_raw.get("allow", [])
    if not isinstance(allow_raw, list) or not all(isinstance(p, str) for p in allow_raw):
        raise ConfigError(f"[env.{name}.network].allow must be a list of strings")
    network_allow: list[str] = []
    for pattern in allow_raw:
        try:
            rule = egress.parse_rule(pattern)
        except egress.EgressError as exc:
            raise ConfigError(f"[env.{name}.network].allow: {exc}") from None
        network_allow.append(f"*.{rule.host}" if rule.wildcard else rule.host)
    ports_raw = network_raw.get("ports", [443, 80])
    if not isinstance(ports_raw, list) or not all(
        isinstance(port, int) and not isinstance(port, bool) for port in ports_raw
    ):
        raise ConfigError(f"[env.{name}.network].ports must be a list of integers")
    for port in ports_raw:
        if not 0 < port < 65536:
            raise ConfigError(f"[env.{name}.network].ports: invalid port {port}")
    allow_private = bool(network_raw.get("allow_private", False))
    if network_mode != "proxy" and (
        network_allow
        or allow_private
        or ports_raw != [443, 80]
    ):
        raise ConfigError(
            f"[env.{name}.network]: allow, ports and allow_private are only "
            "valid with mode=proxy"
        )

    security_raw = merged["security"]
    if not isinstance(security_raw, dict):
        raise ConfigError(f"[env.{name}.security] must be a table")
    _check_keys(security_raw, {"seccomp"}, f"[env.{name}.security]")
    security_seccomp = security_raw.get("seccomp", "default")
    if security_seccomp not in ("off", "default", "strict"):
        raise ConfigError(f"[env.{name}]: invalid seccomp level {security_seccomp!r}")

    secrets_raw = merged["secrets"]
    if not isinstance(secrets_raw, dict):
        raise ConfigError(f"[env.{name}.secrets] must be a table")
    _check_keys(secrets_raw, {"allow"}, f"[env.{name}.secrets]")
    allow = secrets_raw.get("allow", [])
    if not isinstance(allow, list) or not all(isinstance(p, str) for p in allow):
        raise ConfigError(f"[env.{name}.secrets].allow must be a list of strings")

    vars_raw = merged["vars"]
    if not isinstance(vars_raw, dict):
        raise ConfigError(f"[env.{name}.vars] must be a table")
    env_vars: dict[str, str] = {}
    for key, value in vars_raw.items():
        if not isinstance(key, str) or not VAR_RE.match(key):
            raise ConfigError(f"[env.{name}.vars]: invalid variable name {key!r}")
        if key in RESERVED_VARS:
            raise ConfigError(f"[env.{name}.vars]: {key} is reserved")
        if not isinstance(value, str):
            raise ConfigError(f"[env.{name}.vars].{key} must be a string")
        env_vars[key] = value

    workspace = merged["workspace"]
    if not isinstance(workspace, str):
        raise ConfigError(f"[env.{name}].workspace must be a string")
    if Path(workspace).is_absolute():
        raise ConfigError(f"[env.{name}].workspace must be relative to the project root")
    workspace_path = (project_root / workspace).resolve()
    if not workspace_path.is_relative_to(project_root.resolve()):
        raise ConfigError(f"[env.{name}].workspace escapes the project root")

    workspace_mode = merged["workspace_mode"]
    if workspace_mode not in WORKSPACE_MODES:
        raise ConfigError(f"[env.{name}]: invalid workspace_mode {workspace_mode!r}")
    usr = merged["usr"]
    if usr not in USR_MODES:
        raise ConfigError(f"[env.{name}]: invalid usr mode {usr!r}")
    git = merged["git"]
    if git not in GIT_MODES:
        raise ConfigError(f"[env.{name}]: invalid git mode {git!r}")

    _enforce_policy(
        name,
        global_cfg.policy,
        resources=resources,
        usr=usr,
        network_mode=network_mode,
        network_allow=tuple(network_allow),
        secrets=allow,
        seccomp=security_seccomp,
    )

    return EnvConfig(
        name=name,
        profile=profile_name,
        workspace=workspace,
        workspace_mode=workspace_mode,
        usr=usr,
        git=git,
        resources=resources,
        storage_soft_max=soft_max,
        network_mode=network_mode,
        network_allow=tuple(network_allow),
        network_ports=tuple(ports_raw),
        network_allow_private=allow_private,
        security_seccomp=security_seccomp,
        secrets=tuple(allow),
        vars=env_vars,
    )


def _enforce_policy(
    name: str,
    policy: Policy,
    *,
    resources: Resources,
    usr: str,
    network_mode: str,
    network_allow: tuple[str, ...],
    secrets: list[str],
    seccomp: str,
) -> None:
    where = f"[env.{name}]"
    if usr in ("ephemeral", "persistent") and not policy.allow_writable_usr:
        raise PolicyError(f"{where}: writable /usr is disabled by the global policy")
    if usr == "persistent" and not policy.allow_persistent_usr:
        raise PolicyError(f"{where}: persistent /usr is disabled by the global policy")
    if seccomp == "off" and not policy.allow_seccomp_off:
        raise PolicyError(
            f"{where}: seccomp is disabled by the global policy; "
            "set allow_seccomp_off = true to accept the weaker sandbox"
        )
    if network_mode not in policy.network_modes:
        raise PolicyError(
            f"{where}: network mode {network_mode!r} is not allowed by the global policy "
            f"(allowed: {', '.join(policy.network_modes)})"
        )
    if network_mode == "open" and not policy.allow_open_network:
        raise PolicyError(
            f"{where}: open networking is disabled by the global policy; "
            "set allow_open_network = true to accept the unsafe mode"
        )
    if network_mode == "proxy":
        uncovered = egress.find_uncovered(
            list(policy.egress_allow), list(network_allow)
        )
        if uncovered is not None:
            raise PolicyError(
                f"{where}: host {uncovered!r} is not covered by "
                "policy.egress_allow in the global config"
            )
    if resources.memory_max > policy.max_memory:
        raise PolicyError(
            f"{where}: memory_max {format_bytes(resources.memory_max)} exceeds the "
            f"global ceiling {format_bytes(policy.max_memory)}"
        )
    if resources.memory_high > policy.max_high:
        raise PolicyError(
            f"{where}: memory_high {format_bytes(resources.memory_high)} exceeds the "
            f"global ceiling {format_bytes(policy.max_high)}"
        )
    if resources.tasks_max > policy.max_tasks:
        raise PolicyError(
            f"{where}: tasks_max {resources.tasks_max} exceeds the global ceiling "
            f"{policy.max_tasks}"
        )
    if resources.cpu_quota > policy.max_cpu_quota:
        raise PolicyError(
            f"{where}: cpu_quota {resources.cpu_quota}% exceeds the global ceiling "
            f"{policy.max_cpu_quota}%"
        )
    if resources.tmp_size > policy.max_tmp_size:
        raise PolicyError(
            f"{where}: tmp_size {format_bytes(resources.tmp_size)} exceeds the "
            f"global ceiling {format_bytes(policy.max_tmp_size)}"
        )
    for raw_path in secrets:
        path = Path(raw_path).expanduser()
        if not path.is_absolute():
            raise PolicyError(f"{where}: secret path {raw_path!r} must be absolute")
        resolved = str(path.resolve())
        if not any(
            resolved == allowed or resolved.startswith(allowed.rstrip("/") + "/")
            for allowed in (str(Path(p).expanduser().resolve()) for p in policy.secrets_paths)
        ):
            raise PolicyError(
                f"{where}: secret {raw_path!r} is not allowed by the global policy; "
                "add it to [policy].secrets_paths in ~/.config/openjail/config.toml"
            )
