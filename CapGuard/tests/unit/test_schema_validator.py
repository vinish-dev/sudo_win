"""Unit tests for CapGuard lockfile schema validation and deterministic serialization."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from capguard.policy import (
    SchemaValidationError,
    SchemaVersionError,
    normalize_posix_path,
    parse_lockfile,
    serialize_lockfile,
    write_lockfile,
)


def _valid_lockfile_dict() -> dict:
    return {
        "schema_version": "1.0",
        "generated_at_utc": "2026-12-20T13:25:00.000Z",
        "ecosystem": "python",
        "project_root_hash": "sha256-" + ("a" * 64),
        "packages": {
            "python-dotenv@1.0.1": {
                "direct": True,
                "source": {
                    "registry": "pypi",
                    "resolved_url": (
                        "https://files.pythonhosted.org/packages/"
                        "python_dotenv-1.0.1-py3-none-any.whl"
                    ),
                    "integrity_hash": (
                        "sha256-f7b63ef50f1b690dddf550d03497b66"
                        "d609393b40b564ed0d674909a68ebf16a"
                    ),
                },
                "install_scripts_detected": [],
                "dynamic_code_flags": [],
                "capabilities": {
                    "fs_read": ["./.env"],
                    "fs_write": [],
                    "env_read": {"allow": [], "deny_sensitive": True},
                    "network": {"enabled": False, "allow_hosts": []},
                    "subprocess": {"enabled": False, "allow_executables": []},
                },
                "approval": {
                    "status": "approved",
                    "approved_at": "2026-12-20T13:20:00.000Z",
                    "approved_by_note": "Approved via CLI",
                    "reason": "Loads .env at startup",
                },
            },
            "date-helper@1.0.0": {
                "direct": False,
                "source": {
                    "registry": "pypi",
                    "resolved_url": "https://files.pythonhosted.org/packages/date_helper-1.0.0-py3-none-any.whl",
                    "integrity_hash": None,
                },
                "install_scripts_detected": [],
                "dynamic_code_flags": [],
                "capabilities": {
                    "fs_read": [],
                    "fs_write": [],
                    "env_read": {"allow": [], "deny_sensitive": True},
                    "network": {"enabled": False, "allow_hosts": []},
                    "subprocess": {"enabled": False, "allow_executables": []},
                },
                "approval": {
                    "status": "auto-baseline",
                    "approved_at": None,
                    "approved_by_note": None,
                    "reason": "Pure utility",
                },
            },
        },
    }


def test_valid_lockfile_parses() -> None:
    lockfile = parse_lockfile(_valid_lockfile_dict())
    assert lockfile.schema_version == "1.0"
    assert "python-dotenv@1.0.1" in lockfile.packages


@pytest.mark.parametrize("bad_version", ["2.0", "0.9", "99.0"])
def test_unsupported_major_version_fails_closed(bad_version: str) -> None:
    payload = _valid_lockfile_dict()
    payload["schema_version"] = bad_version
    with pytest.raises(SchemaVersionError):
        parse_lockfile(payload)


@pytest.mark.parametrize("malformed_version", [None, "", "1", "v1.0", 1.0])
def test_malformed_or_missing_schema_version_fails(malformed_version: object) -> None:
    payload = _valid_lockfile_dict()
    if malformed_version is None:
        del payload["schema_version"]
    else:
        payload["schema_version"] = malformed_version
    with pytest.raises(SchemaValidationError):
        parse_lockfile(payload)


def test_minor_version_1_1_ignores_extra_keys_with_warning(
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = _valid_lockfile_dict()
    payload["schema_version"] = "1.1"
    payload["future_optional_field"] = {"note": "ignored"}

    lockfile = parse_lockfile(payload)
    assert lockfile.schema_version == "1.1"
    assert "ignoring unrecognized optional keys" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("section", "field"),
    [
        ("package", "install_scripts_detected"),
        ("package", "dynamic_code_flags"),
        ("capabilities", "fs_read"),
        ("capabilities", "fs_write"),
        ("env_read", "allow"),
        ("network", "allow_hosts"),
        ("subprocess", "allow_executables"),
    ],
)
def test_null_arrays_are_rejected(section: str, field: str) -> None:
    payload = _valid_lockfile_dict()
    pkg = payload["packages"]["date-helper@1.0.0"]
    if section == "package":
        pkg[field] = None
    elif section == "capabilities":
        pkg["capabilities"][field] = None
    else:
        pkg["capabilities"][section][field] = None

    with pytest.raises(SchemaValidationError):
        parse_lockfile(payload)


@pytest.mark.parametrize("wildcard", ["*", "/"])
def test_wildcard_fs_grants_are_rejected(wildcard: str) -> None:
    payload = _valid_lockfile_dict()
    payload["packages"]["date-helper@1.0.0"]["capabilities"]["fs_read"] = [wildcard]
    with pytest.raises(SchemaValidationError):
        parse_lockfile(payload)


def test_disabled_network_and_subprocess_must_have_empty_allowlists() -> None:
    payload = _valid_lockfile_dict()
    payload["packages"]["date-helper@1.0.0"]["capabilities"]["network"]["allow_hosts"] = [
        "example.com:443"
    ]
    with pytest.raises(SchemaValidationError):
        parse_lockfile(payload)

    payload2 = _valid_lockfile_dict()
    payload2["packages"]["date-helper@1.0.0"]["capabilities"]["subprocess"][
        "allow_executables"
    ] = ["git"]
    with pytest.raises(SchemaValidationError):
        parse_lockfile(payload2)


def test_normalize_posix_path() -> None:
    assert normalize_posix_path(r".env") == "./.env"
    assert normalize_posix_path(r"data\cache\out.json") == "./data/cache/out.json"
    assert normalize_posix_path("./a/../.env") == "./.env"
    assert normalize_posix_path("./logs/") == "./logs"
    assert normalize_posix_path("/etc/passwd") == "/etc/passwd"

    with pytest.raises(ValueError):
        normalize_posix_path("*")
    with pytest.raises(ValueError):
        normalize_posix_path("/")


def test_serialize_lockfile_is_deterministic_and_formatted() -> None:
    payload = _valid_lockfile_dict()
    payload["packages"]["date-helper@1.0.0"]["capabilities"]["fs_read"] = [
        r"data\z.txt",
        "./a/../a.txt",
    ]
    lockfile = parse_lockfile(payload)
    serialized = serialize_lockfile(lockfile)

    assert serialized.endswith("\n")
    assert not serialized.endswith("\n\n")
    assert "\r\n" not in serialized

    parsed = json.loads(serialized)
    assert list(parsed["packages"].keys()) == ["date-helper@1.0.0", "python-dotenv@1.0.1"]
    assert parsed["packages"]["date-helper@1.0.0"]["capabilities"]["fs_read"] == [
        "./a.txt",
        "./data/z.txt",
    ]


def test_write_lockfile_avoids_volatile_timestamp_churn(tmp_path: Path) -> None:
    lock_path = tmp_path / "capguard-lock.json"
    first = parse_lockfile(_valid_lockfile_dict())
    assert write_lockfile(first, lock_path) is True
    initial_bytes = lock_path.read_bytes()

    second_dict = copy.deepcopy(_valid_lockfile_dict())
    second_dict["generated_at_utc"] = "2026-12-21T00:00:00.000Z"
    second = parse_lockfile(second_dict)
    assert write_lockfile(second, lock_path) is False
    assert lock_path.read_bytes() == initial_bytes
