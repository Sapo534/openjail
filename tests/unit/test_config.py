# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path

import pytest
from helpers import write_project

from openjail import config
from openjail.config import DEFAULT_GLOBAL, GIB, load_global, resolve_env
from openjail.errors import ConfigError, NotFound, PolicyError
from openjail.project import load_project


def resolve(root: Path, name: str, conf: Path | None = None):
    raw = load_project(root)
    cfg_dir = conf or (root / "cfg")
    global_cfg = load_global(cfg_dir)
    return resolve_env(raw, global_cfg, name, cfg_dir, root)


def test_size_and_cpu_parsing():
    assert config.parse_size("6G") == 6 * GIB
    assert config.parse_size("512M") == 512 * 1024**2
    assert config.parse_size("1024") == 1024
    assert config.parse_cpu("400%") == 400
    assert config.parse_cpu(200) == 200
    with pytest.raises(ConfigError):
        config.parse_size("six gigs")
    with pytest.raises(ConfigError):
        config.parse_cpu("400")


def test_profile_defaults_and_env_override(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[defaults]
profile = "minimal"
[env.work]
profile = "minimal"
[env.work.resources]
memory_max = "3G"
memory_high = "2G"
""",
    )
    cfg = resolve(root, "work")
    assert cfg.profile == "minimal"
    assert cfg.resources.memory_max == 3 * GIB
    assert cfg.resources.memory_high == 2 * GIB
    assert cfg.resources.cpu_quota == 200
    assert cfg.usr == "ro"
    assert cfg.network_mode == "off"


def test_untrusted_profile_sets_git_read_only(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.safe]
profile = "untrusted"
""",
    )
    cfg = resolve(root, "safe")
    assert cfg.git == "ro"
    assert cfg.usr == "ephemeral"
    assert cfg.security_seccomp == "strict"
    assert cfg.resources.memory_max == 1 * GIB


def test_unknown_key_is_rejected(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
memory = "8G"
""",
    )
    with pytest.raises(ConfigError, match="unknown key"):
        resolve(root, "work")


def test_unknown_resource_key_is_rejected(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.resources]
memory = "8G"
""",
    )
    with pytest.raises(ConfigError, match="unknown key"):
        resolve(root, "work")


def test_invalid_env_name(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.my-app]
profile = "minimal"
""",
    )
    with pytest.raises(ConfigError, match="invalid environment name"):
        resolve(root, "my-app")


def test_workspace_escape_is_rejected(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
workspace = "../.."
""",
    )
    with pytest.raises(ConfigError, match="escapes the project root"):
        resolve(root, "work")


def test_memory_high_must_not_exceed_max(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.resources]
memory_max = "1G"
memory_high = "2G"
""",
    )
    with pytest.raises(ConfigError, match="must not exceed"):
        resolve(root, "work")


def test_policy_memory_ceiling(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "config.toml").write_text('[policy]\nmax_memory = "1G"\n')
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
""",
    )
    with pytest.raises(PolicyError, match="exceeds"):
        resolve(root, "work", conf)


def test_policy_network_ceiling(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "config.toml").write_text('[policy]\nnetwork_modes = ["off"]\n')
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
mode = "proxy"
allow = ["api.example.com"]
""",
    )
    with pytest.raises(PolicyError, match="network mode"):
        resolve(root, "work", conf)


def proxy_policy(tmp_path, allow: str) -> Path:
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "config.toml").write_text(
        '[policy]\nnetwork_modes = ["off", "proxy"]\negress_allow = [' + allow + "]\n"
    )
    return conf


def test_proxy_allow_subset_and_fields(tmp_path):
    conf = proxy_policy(tmp_path, '"api.example.com", "*.npmjs.org"')
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
mode = "proxy"
allow = ["api.example.com", "registry.npmjs.org"]
ports = [443]
allow_private = true
""",
    )
    cfg = resolve(root, "work", conf)
    assert cfg.network_allow == ("api.example.com", "registry.npmjs.org")
    assert cfg.network_ports == (443,)
    assert cfg.network_allow_private is True


def test_proxy_allow_outside_policy(tmp_path):
    conf = proxy_policy(tmp_path, '"api.example.com"')
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
mode = "proxy"
allow = ["evil.example"]
""",
    )
    with pytest.raises(PolicyError, match="not covered"):
        resolve(root, "work", conf)


def test_wildcard_policy_covers_subdomain_but_not_apex(tmp_path):
    conf = proxy_policy(tmp_path, '"*.example.com"')
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
mode = "proxy"
allow = ["api.example.com"]
""",
    )
    assert resolve(root, "work", conf).network_allow == ("api.example.com",)

    apex = write_project(
        tmp_path / "apex",
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
mode = "proxy"
allow = ["example.com"]
""",
    )
    with pytest.raises(PolicyError, match="not covered"):
        resolve(apex, "work", conf)


def test_network_rejects_ip_literal_and_bad_port(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
allow = ["1.2.3.4"]
""",
    )
    with pytest.raises(ConfigError, match="IP literals"):
        resolve(root, "work")

    bad_port = write_project(
        tmp_path / "port",
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
ports = [70000]
""",
    )
    with pytest.raises(ConfigError, match="invalid port"):
        resolve(bad_port, "work")


def test_network_unknown_key_rejected(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.network]
nope = true
""",
    )
    with pytest.raises(ConfigError, match="unknown key"):
        resolve(root, "work")


def test_secret_requires_policy_allowlist(tmp_path):
    root = write_project(
        tmp_path,
        """
version = 1
[env.work]
profile = "minimal"
[env.work.secrets]
allow = ["/etc/hostname"]
""",
    )
    with pytest.raises(PolicyError, match="not allowed by the global policy"):
        resolve(root, "work")


def test_secret_allowed_by_policy(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    secret = tmp_path / "token"
    secret.write_text("x")
    (conf / "config.toml").write_text(f'[policy]\nsecrets_paths = ["{secret}"]\n')
    root = write_project(
        tmp_path,
        f"""
version = 1
[env.work]
profile = "minimal"
[env.work.secrets]
allow = ["{secret}"]
""",
    )
    cfg = resolve(root, "work", conf)
    assert cfg.secrets == (str(secret),)


def test_missing_env(tmp_path):
    root = write_project(tmp_path, "version = 1\n")
    with pytest.raises(NotFound):
        resolve(root, "nope")


def test_project_version_is_enforced(tmp_path):
    root = write_project(tmp_path, "version = 2\n")
    with pytest.raises(ConfigError, match="unsupported version"):
        load_project(root)


def test_defaults_without_global_config(tmp_path):
    root = write_project(tmp_path, 'version = 1\n[env.x]\n')
    raw = load_project(root)
    cfg = resolve_env(raw, DEFAULT_GLOBAL, "x", tmp_path / "cfg", root)
    assert cfg.profile == DEFAULT_GLOBAL.default_profile
    assert Path(root / cfg.workspace).resolve() == root.resolve()


def test_seccomp_defaults_to_default(tmp_path):
    root = write_project(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    assert resolve(root, "work").security_seccomp == "default"


def test_seccomp_strict_override(tmp_path):
    root = write_project(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.security]\nseccomp = "strict"\n',
    )
    assert resolve(root, "work").security_seccomp == "strict"


def test_seccomp_off_requires_policy(tmp_path):
    root = write_project(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.security]\nseccomp = "off"\n',
    )
    with pytest.raises(PolicyError, match="seccomp is disabled"):
        resolve(root, "work")


def test_seccomp_off_allowed_by_policy(tmp_path):
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "config.toml").write_text("[policy]\nallow_seccomp_off = true\n")
    root = write_project(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.security]\nseccomp = "off"\n',
    )
    assert resolve(root, "work", conf).security_seccomp == "off"


def test_unknown_security_key_rejected(tmp_path):
    root = write_project(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.security]\nfoo = "bar"\n',
    )
    with pytest.raises(ConfigError, match="unknown key"):
        resolve(root, "work")


def open_policy(tmp_path, allowed: bool) -> Path:
    conf = tmp_path / "openconf"
    conf.mkdir()
    flag = "true" if allowed else "false"
    (conf / "config.toml").write_text(
        '[policy]\nnetwork_modes = ["off", "open"]\n'
        f"allow_open_network = {flag}\n"
    )
    return conf


def test_open_mode_requires_policy_flag(tmp_path):
    conf = open_policy(tmp_path, False)
    root = write_project(
        tmp_path / "project",
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.network]\nmode = "open"\n',
    )
    with pytest.raises(PolicyError, match="open networking"):
        resolve(root, "work", conf)


def test_open_mode_allowed_by_policy(tmp_path):
    conf = open_policy(tmp_path, True)
    root = write_project(
        tmp_path / "project",
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.network]\nmode = "open"\n',
    )
    assert resolve(root, "work", conf).network_mode == "open"


def test_proxy_fields_rejected_outside_proxy_mode(tmp_path):
    root = write_project(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n'
        '[env.work.network]\nmode = "off"\nallow = ["api.example.com"]\n',
    )
    with pytest.raises(ConfigError, match="only valid with mode=proxy"):
        resolve(root, "work")
