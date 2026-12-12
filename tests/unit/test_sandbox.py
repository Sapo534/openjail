# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path

import pytest
from helpers import write_project

from openjail import sandbox
from openjail.config import DEFAULT_GLOBAL, GIB, GlobalConfig, Policy, resolve_env
from openjail.project import load_project


def make_cfg(tmp_path: Path, body: str, name: str = "work"):
    write_project(tmp_path, body)
    raw = load_project(tmp_path)
    return resolve_env(raw, DEFAULT_GLOBAL, name, tmp_path / "cfg", tmp_path)


def build(cfg, tmp_path, command=("id",), cwd=None):
    return sandbox.build_argv(
        cfg,
        project_root=tmp_path,
        instance_root=tmp_path / ".instance",
        cwd=cwd or tmp_path,
        command=list(command),
    )


def has_subsequence(argv: list[str], needle: list[str]) -> bool:
    size = len(needle)
    return any(argv[index : index + size] == needle for index in range(len(argv) - size + 1))


def test_security_flags_are_present(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    argv = build(cfg, tmp_path)
    assert argv[0] == "bwrap"
    for flag in (
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--clearenv",
        "--new-session",
        "--die-with-parent",
    ):
        assert flag in argv
    assert argv[argv.index("/run") - 1] == "--tmpfs"
    assert has_subsequence(argv, ["--size", str(cfg.resources.tmp_size), "--tmpfs", "/tmp"])
    assert "--chdir" in argv


def test_host_home_and_run_sockets_are_not_mounted(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    argv = build(cfg, tmp_path)
    assert str(home) not in argv
    assert "/run/user" not in " ".join(argv)
    assert "/var/run" not in argv


def test_workspace_is_bound_at_the_same_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    argv = build(cfg, tmp_path)
    assert has_subsequence(argv, ["--bind", str(tmp_path), str(tmp_path)])


def test_workspace_read_only(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = make_cfg(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\nworkspace_mode = "ro"\n',
    )
    argv = build(cfg, tmp_path)
    assert has_subsequence(argv, ["--ro-bind", str(tmp_path), str(tmp_path)])


def test_git_read_only_binds_dotgit(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / ".git").mkdir()
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\ngit = "ro"\n')
    argv = build(cfg, tmp_path)
    git = str(tmp_path / ".git")
    assert has_subsequence(argv, ["--ro-bind", git, git])


def test_git_unmounted_hides_dotgit(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / ".git").mkdir()
    cfg = make_cfg(
        tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\ngit = "unmounted"\n'
    )
    argv = build(cfg, tmp_path)
    assert has_subsequence(argv, ["--tmpfs", str(tmp_path / ".git")])


def test_usr_modes(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    ro = build(make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n'), tmp_path)
    assert has_subsequence(ro, ["--ro-bind", "/usr", "/usr"])

    ephemeral = build(
        make_cfg(
            tmp_path,
            'version = 1\n[env.work]\nprofile = "minimal"\nusr = "ephemeral"\n',
        ),
        tmp_path,
    )
    assert has_subsequence(ephemeral, ["--overlay-src", "/usr", "--tmp-overlay", "/usr"])

    persistent = build(
        make_cfg(
            tmp_path,
            'version = 1\n[env.work]\nprofile = "minimal"\nusr = "persistent"\n',
        ),
        tmp_path,
    )
    assert has_subsequence(
        persistent,
        [
            "--overlay-src",
            "/usr",
            "--overlay",
            str(tmp_path / ".instance" / "usr-rw"),
            str(tmp_path / ".instance" / "usr-work"),
            "/usr",
        ],
    )


def test_secret_mapping_under_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    secret = home / ".config" / "token"
    secret.parent.mkdir()
    secret.write_text("x")
    assert sandbox.secret_destination(secret) == "/home/agent/.config/token"


def test_secret_mapping_outside_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    secret = tmp_path / "outside"
    secret.write_text("x")
    assert sandbox.secret_destination(secret) == str(secret)


def test_cwd_inside_workspace_is_preserved(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    sub = tmp_path / "src" / "deep"
    sub.mkdir(parents=True)
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    argv = build(cfg, tmp_path, cwd=sub)
    assert argv[argv.index("--chdir") + 1] == str(sub)


def test_env_is_cleared_before_vars(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = make_cfg(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.vars]\nFOO = "bar"\n',
    )
    argv = build(cfg, tmp_path)
    clear = argv.index("--clearenv")
    foo = argv.index("FOO")
    assert clear < foo
    assert argv[foo + 1] == "bar"


def test_reserved_vars_are_rejected(tmp_path):
    with pytest.raises(Exception, match="reserved"):
        make_cfg(
            tmp_path,
            'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.vars]\nHOME = "/x"\n',
        )


def test_kernel_proc_files_are_masked(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    argv = build(cfg, tmp_path)
    for path in ("/proc/kallsyms", "/proc/kcore"):
        if Path(path).exists():
            assert has_subsequence(argv, ["--ro-bind", str(sandbox.EMPTY_FILE), path])


def open_cfg(tmp_path):
    write_project(
        tmp_path,
        'version = 1\n[env.work]\nprofile = "minimal"\n[env.work.network]\nmode = "open"\n',
    )
    raw = load_project(tmp_path)
    policy = Policy(
        network_modes=("off", "open"),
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
        allow_open_network=True,
    )
    global_cfg = GlobalConfig(default_profile="minimal", policy=policy)
    return resolve_env(raw, global_cfg, "work", tmp_path / "cfg", tmp_path)


def test_open_mode_shares_the_host_network(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = open_cfg(tmp_path)
    argv = build(cfg, tmp_path)
    assert has_subsequence(argv, ["--unshare-all", "--share-net"])
    assert has_subsequence(argv, ["--unshare-user", "--uid", "0", "--gid", "0"])
    assert has_subsequence(argv, ["--cap-drop", "ALL"])
    assert "HTTP_PROXY" not in argv
    assert "/run/openjail/egress.sock" not in argv
    resolv = str(tmp_path / ".instance" / "net" / "resolv.conf")
    assert has_subsequence(argv, ["--ro-bind", resolv, "/etc/resolv.conf"])


def test_off_mode_does_not_share_the_network(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    cfg = make_cfg(tmp_path, 'version = 1\n[env.work]\nprofile = "minimal"\n')
    argv = build(cfg, tmp_path)
    assert "--share-net" not in argv
    assert not has_subsequence(argv, ["--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf"])
