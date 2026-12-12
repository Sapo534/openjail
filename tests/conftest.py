# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path

import pytest


def write_project(root: Path, body: str) -> Path:
    project_dir = root / ".openjail"
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "config.toml").write_text(body)
    return root


@pytest.fixture
def xdg(tmp_path, monkeypatch):
    data = tmp_path / "data"
    conf = tmp_path / "config"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(conf))
    return {"data": data, "config": conf, "project": project, "root": tmp_path}
