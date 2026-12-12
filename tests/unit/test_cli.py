# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest

from openjail import __version__
from openjail.cli import main


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"openjail {__version__}"


def test_short_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["-V"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"openjail {__version__}"
