"""Fail-closed Linux Landlock ABI v1-v7 ctypes syscall wrapper."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from pathlib import Path

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

PR_SET_NO_NEW_PRIVS = 38

LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

# Filesystem access rights (ABI v1-v5)
LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13  # ABI v2
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14  # ABI v3
LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15  # ABI v5

# Network TCP access rights (ABI v4+)
LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1

# IPC / Signal scope flags (ABI v6+)
LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LANDLOCK_SCOPE_SIGNAL = 1 << 1

FS_READ_ONLY = (
    LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
)

FS_WRITE_FILE_MASK = (
    LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE
)


class LandlockError(RuntimeError):
    """Raised when a required Linux Landlock or prctl operation fails."""

    def __init__(self, message: str, *, errno_val: int | None = None) -> None:
        super().__init__(message)
        self.errno_val = errno_val


class LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class LandlockPathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class LandlockNetPortAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


def handled_fs_mask_for_abi(abi: int) -> int:
    """Return the exact handled_access_fs bitmask supported by the probed ABI."""
    mask = (1 << 13) - 1  # ABI v1 bits 0..12
    if abi >= 2:
        mask |= LANDLOCK_ACCESS_FS_REFER
    if abi >= 3:
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE
    if abi >= 5:
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV
    return mask


def _get_libc() -> ctypes.CDLL:
    if not sys.platform.startswith("linux"):
        raise LandlockError(f"Landlock is only supported on Linux (got {sys.platform})")
    try:
        return ctypes.CDLL(None, use_errno=True)
    except OSError as exc:
        raise LandlockError(f"failed to load libc: {exc}") from exc


def apply_no_new_privs() -> None:
    """Enforce PR_SET_NO_NEW_PRIVS on the current process."""
    libc = _get_libc()
    prctl_fn = libc.prctl
    prctl_fn.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl_fn.restype = ctypes.c_int
    ctypes.set_errno(0)
    res = int(prctl_fn(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    if res != 0:
        err = ctypes.get_errno()
        raise LandlockError(
            f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)} (errno={err})",
            errno_val=err,
        )


def create_ruleset(abi: int, *, handle_net: bool = True, handle_scope: bool = False) -> int:
    """Create a Landlock ruleset FD masked strictly to the probed kernel ABI."""
    if abi < 1:
        raise LandlockError(f"invalid Landlock ABI version: {abi}")

    libc = _get_libc()
    syscall_fn = libc.syscall
    syscall_fn.argtypes = [ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    syscall_fn.restype = ctypes.c_long

    handled_fs = handled_fs_mask_for_abi(abi)
    handled_net = (
        (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP)
        if (abi >= 4 and handle_net)
        else 0
    )
    scoped = (
        (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL)
        if (abi >= 6 and handle_scope)
        else 0
    )

    attr = LandlockRulesetAttr(
        handled_access_fs=handled_fs,
        handled_access_net=handled_net,
        scoped=scoped,
    )
    if abi >= 6:
        attr_size = 24
    elif abi >= 4:
        attr_size = 16
    else:
        attr_size = 8

    ctypes.set_errno(0)
    fd = int(syscall_fn(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), attr_size, 0))
    if fd < 0:
        err = ctypes.get_errno()
        raise LandlockError(
            f"landlock_create_ruleset(abi={abi}) failed: {os.strerror(err)} (errno={err})",
            errno_val=err,
        )
    return fd


def add_path_rule(ruleset_fd: int, path: Path, allowed_access: int, abi: int) -> None:
    """Add a LANDLOCK_RULE_PATH_BENEATH rule for an existing file or directory."""
    libc = _get_libc()
    syscall_fn = libc.syscall
    syscall_fn.argtypes = [
        ctypes.c_long,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    syscall_fn.restype = ctypes.c_long

    masked_access = allowed_access & handled_fs_mask_for_abi(abi)
    o_path = getattr(os, "O_PATH", os.O_RDONLY)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)

    try:
        parent_fd = os.open(str(path), o_path | o_cloexec)
    except OSError as exc:
        raise LandlockError(
            f"landlock failed to open path {path}: {exc.strerror} (errno={exc.errno})",
            errno_val=exc.errno,
        ) from exc

    try:
        # Landlock rejects directory-only rights (e.g. READ_DIR, REMOVE_FILE) on regular files.
        if not path.is_dir():
            masked_access &= (
                LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_TRUNCATE
            )
        if masked_access == 0:
            return

        attr = LandlockPathBeneathAttr(allowed_access=masked_access, parent_fd=parent_fd)
        ctypes.set_errno(0)
        res = int(
            syscall_fn(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                ctypes.byref(attr),
                0,
            )
        )
        if res != 0:
            err = ctypes.get_errno()
            raise LandlockError(
                f"landlock_add_rule(path={path}) failed: {os.strerror(err)} (errno={err})",
                errno_val=err,
            )
    finally:
        os.close(parent_fd)


def add_net_port_rule(ruleset_fd: int, port: int, allowed_access: int, abi: int) -> None:
    """Add a LANDLOCK_RULE_NET_PORT rule (requires ABI v4+)."""
    if abi < 4:
        return
    if not (0 <= port <= 65535):
        raise LandlockError(f"invalid TCP port for Landlock rule: {port}", errno_val=errno.EINVAL)

    libc = _get_libc()
    syscall_fn = libc.syscall
    syscall_fn.argtypes = [
        ctypes.c_long,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    syscall_fn.restype = ctypes.c_long

    attr = LandlockNetPortAttr(allowed_access=allowed_access, port=port)
    ctypes.set_errno(0)
    res = int(
        syscall_fn(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_NET_PORT,
            ctypes.byref(attr),
            0,
        )
    )
    if res != 0:
        err = ctypes.get_errno()
        raise LandlockError(
            f"landlock_add_rule(port={port}) failed: {os.strerror(err)} (errno={err})",
            errno_val=err,
        )


def restrict_self(ruleset_fd: int) -> None:
    """Enforce the constructed Landlock ruleset on the current process."""
    libc = _get_libc()
    syscall_fn = libc.syscall
    syscall_fn.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_uint32]
    syscall_fn.restype = ctypes.c_long

    ctypes.set_errno(0)
    res = int(syscall_fn(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0))
    if res != 0:
        err = ctypes.get_errno()
        raise LandlockError(
            f"landlock_restrict_self() failed: {os.strerror(err)} (errno={err})",
            errno_val=err,
        )
