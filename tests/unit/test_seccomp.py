# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import struct

import pytest

from openjail import seccomp
from openjail.errors import ConfigError


def instructions(data: bytes) -> list[tuple[int, int, int, int]]:
    return [
        struct.unpack("<HBBI", data[index : index + 8])
        for index in range(0, len(data), 8)
    ]


def test_off_produces_no_filter():
    assert seccomp.build_filter("off") == b""
    assert seccomp.blocked_syscalls("off") == {}


def test_default_filter_structure():
    data = seccomp.build_filter("default")
    assert len(data) % 8 == 0
    program = instructions(data)
    assert program[0][0] == 0x20
    assert program[0][3] == 4  # load arch
    assert program[1][0] == 0x15
    assert program[1][1] == 1 and program[1][2] == 0  # match skips the error
    assert program[-1][0] == 0x06
    assert program[-1][3] == seccomp.SECCOMP_RET_ALLOW
    assert any(
        code == 0x06 and value == (seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM)
        for code, _, _, value in program
    )


def test_strict_is_a_superset():
    default = seccomp.blocked_syscalls("default")
    strict = seccomp.blocked_syscalls("strict")
    assert set(default) < set(strict)
    assert strict["kcmp"] == 312
    assert "io_uring_setup" in default


def test_blocked_numbers_are_unique():
    values = list(seccomp.blocked_syscalls("default").values())
    assert len(values) == len(set(values))


def test_unknown_level_rejected():
    with pytest.raises(ConfigError, match="unknown seccomp level"):
        seccomp.blocked_syscalls("nope")


def test_unsupported_arch_rejected():
    with pytest.raises(ConfigError, match="not implemented"):
        seccomp.build_filter("default", "riscv64")


def test_current_arch_is_supported_here():
    assert seccomp.supported("x86_64")
    assert not seccomp.supported("riscv64")
