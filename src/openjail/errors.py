# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations


class OpenJailError(Exception):
    """Base error; every subclass carries a process exit code."""

    code = 1


class UsageError(OpenJailError):
    code = 1


class ConfigError(OpenJailError):
    code = 2


class RuntimeFailure(OpenJailError):
    code = 3


class PolicyError(OpenJailError):
    code = 4


class NotFound(OpenJailError):
    code = 5


class Busy(OpenJailError):
    code = 6


class AlreadyExists(OpenJailError):
    code = 7
