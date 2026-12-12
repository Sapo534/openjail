# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path


def write_project(root: Path, body: str) -> Path:
    project_dir = root / ".openjail"
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "config.toml").write_text(body)
    return root
