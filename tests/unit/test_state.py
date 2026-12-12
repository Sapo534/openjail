# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest

from openjail import state
from openjail.errors import ConfigError


def test_slice_names_nest_by_dash():
    pid = "0123456789abcdef0123"
    assert state.slice_name(pid, "work") == "openjail-01234567-work.slice"
    assert state.session_slice_name(pid) == "openjail-01234567.slice"


def test_cgroup_path_uses_project_slice():
    pid = "0123456789abcdef0123"
    path = state.slice_cgroup(pid, "work")
    assert path.name == "openjail-01234567-work.slice"
    assert path.parent.name == "openjail-01234567.slice"
    assert path.parent.parent.name == "openjail.slice"


def test_invalid_project_id_is_rejected():
    with pytest.raises(ConfigError):
        state.instance_dir("../../etc")


def test_rm_env_dir_refuses_path_outside_instances(xdg, monkeypatch):
    outside = xdg["root"] / "outside"
    outside.mkdir()
    monkeypatch.setattr(state, "env_dir", lambda pid, env: outside)
    with pytest.raises(ConfigError, match="refusing"):
        state.rm_env_dir("0123456789abcdef0123", "work")
    assert outside.exists()


def test_atomic_write_creates_parents(tmp_path):
    target = tmp_path / "a" / "b" / "file"
    state.atomic_write(target, "hello")
    assert target.read_text() == "hello"


def test_project_id_roundtrip(tmp_path):
    (tmp_path / ".openjail").mkdir()
    value = state.ensure_project_id(tmp_path)
    assert state.read_project_id(tmp_path) == value
    assert state.ensure_project_id(tmp_path) == value


def test_slice_name_contains_no_extra_dash_levels():
    pid = "0123456789abcdef0123"
    name = state.slice_name(pid, "my_env")
    assert name.count("-") == 2
