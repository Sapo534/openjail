# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest

from openjail import project
from openjail.errors import AlreadyExists, ConfigError, NotFound


def test_init_creates_project_files(tmp_path):
    project.init_project(tmp_path, "minimal", "work")
    assert (tmp_path / ".openjail" / "config.toml").exists()
    assert (tmp_path / ".openjail" / ".gitignore").exists()
    assert (tmp_path / ".openjail" / ".openjail-id").exists()
    raw = project.load_project(tmp_path)
    assert raw["env"]["work"]["profile"] == "minimal"


def test_init_refuses_existing_project(tmp_path):
    project.init_project(tmp_path, "minimal", None)
    with pytest.raises(AlreadyExists):
        project.init_project(tmp_path, "minimal", None)


def test_append_env_preserves_comments(tmp_path):
    (tmp_path / ".openjail").mkdir()
    path = tmp_path / ".openjail" / "config.toml"
    path.write_text("# keep me\nversion = 1\n")
    project.append_env(tmp_path, "work", "minimal")
    text = path.read_text()
    assert "# keep me" in text
    assert '[env.work]' in text
    assert "profile = \"minimal\"" in text


def test_append_env_refuses_duplicates(tmp_path):
    (tmp_path / ".openjail").mkdir()
    (tmp_path / ".openjail" / "config.toml").write_text(
        'version = 1\n[env.work]\nprofile = "minimal"\n'
    )
    with pytest.raises(AlreadyExists):
        project.append_env(tmp_path, "work", "minimal")


def test_find_project_walks_up(tmp_path):
    project.init_project(tmp_path, "minimal", None)
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    assert project.find_project(nested) == tmp_path


def test_require_project_fails_outside(tmp_path):
    with pytest.raises(NotFound):
        project.require_project(tmp_path)


def test_load_project_rejects_unknown_top_level_key(tmp_path):
    (tmp_path / ".openjail").mkdir()
    (tmp_path / ".openjail" / "config.toml").write_text("version = 1\nnope = true\n")
    with pytest.raises(ConfigError, match="unknown key"):
        project.load_project(tmp_path)


def test_gitignore_ignores_runtime_files(tmp_path):
    project.init_project(tmp_path, "minimal", None)
    body = (tmp_path / ".openjail" / ".gitignore").read_text()
    assert body.splitlines() == ["*", "!.gitignore", "!config.toml"]
