# SPDX-License-Identifier: GPL-3.0-or-later
"""Classic-BPF seccomp denylist.

We block a curated set of dangerous syscalls instead of building an allowlist:
it is small enough to generate in pure Python, does not need libseccomp, and
removes the syscalls used by the common sandbox-escape and data-leak classes.

The filter is an array of ``struct sock_filter`` (8 bytes each), exactly what
``bwrap --seccomp <fd>`` expects.
"""

from __future__ import annotations

import os
import platform
import struct

from .errors import ConfigError

SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
EPERM = 1
ENOSYS = 38

_LOADS_ARCH = 0x20  # BPF_LD | BPF_W | BPF_ABS
_JEQ = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
_RET = 0x06  # BPF_RET | BPF_K

_ARCH_OFFSET = 4
_NR_OFFSET = 0

LEVELS = ("off", "default", "strict")

# x86_64 syscall numbers from <asm/unistd_64.h>.
_BLOCKED = {
    "ptrace": 101,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "bpf": 321,
    "perf_event_open": 298,
    "keyctl": 250,
    "add_key": 248,
    "request_key": 249,
    "io_uring_setup": 425,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "userfaultfd": 323,
    "kexec_load": 246,
    "kexec_file_load": 320,
    "init_module": 175,
    "finit_module": 313,
    "delete_module": 176,
    "mount": 165,
    "umount2": 166,
    "pivot_root": 155,
    "chroot": 161,
    "setns": 308,
    "unshare": 272,
    "open_by_handle_at": 304,
    "name_to_handle_at": 303,
    "fanotify_init": 300,
    "syslog": 103,
    "quotactl": 179,
    "swapon": 167,
    "swapoff": 168,
    "reboot": 169,
    "acct": 163,
    "settimeofday": 164,
    "clock_settime": 227,
    "adjtimex": 159,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "fspick": 433,
    "mount_setattr": 442,
}

_STRICT_EXTRA = {
    "kcmp": 312,
    "pidfd_getfd": 438,
    "memfd_secret": 447,
}

_ARCHES = {
    "x86_64": {"audit": 0xC000003E, "blocked": _BLOCKED, "strict": _STRICT_EXTRA},
}


def current_arch() -> str:
    return platform.machine()


def supported(arch: str | None = None) -> bool:
    return (arch or current_arch()) in _ARCHES


def blocked_syscalls(level: str, arch: str | None = None) -> dict[str, int]:
    if level not in LEVELS:
        raise ConfigError(f"unknown seccomp level {level!r} (expected one of {LEVELS})")
    if level == "off":
        return {}
    table = _ARCHES.get(arch or current_arch())
    if table is None:
        raise ConfigError(
            f"the seccomp denylist is not implemented for {arch or current_arch()}; "
            "set [security].seccomp = \"off\" and allow_seccomp_off = true "
            "in the global policy if you accept the weaker sandbox"
        )
    result = dict(table["blocked"])
    if level == "strict":
        result.update(table["strict"])
    return result


def _ins(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k)


def build_filter(level: str, arch: str | None = None) -> bytes:
    """Return the compiled BPF program, or b"" when seccomp is off."""
    if level == "off":
        return b""
    table = _ARCHES.get(arch or current_arch())
    if table is None:
        raise ConfigError(
            f"the seccomp denylist is not implemented for {arch or current_arch()}"
        )
    calls = sorted(set(blocked_syscalls(level, arch).values()))
    program = [
        _ins(_LOADS_ARCH, 0, 0, _ARCH_OFFSET),
        # arch matches -> skip the error (true jumps one instruction further)
        _ins(_JEQ, 1, 0, table["audit"]),
        _ins(_RET, 0, 0, SECCOMP_RET_ERRNO | ENOSYS),
        _ins(0x20, 0, 0, _NR_OFFSET),
    ]
    for number in calls:
        program.append(_ins(_JEQ, 0, 1, number))
        program.append(_ins(_RET, 0, 0, SECCOMP_RET_ERRNO | EPERM))
    program.append(_ins(_RET, 0, 0, SECCOMP_RET_ALLOW))
    return b"".join(program)


def write_fd(level: str, arch: str | None = None) -> int:
    """Write the program into a memfd and return the descriptor (caller closes)."""
    data = build_filter(level, arch)
    if not data:
        raise ConfigError("seccomp is disabled, no filter to load")
    fd = os.memfd_create("openjail-seccomp", 0)
    try:
        os.write(fd, data)
        os.lseek(fd, 0, 0)
    except OSError:
        os.close(fd)
        raise
    return fd
