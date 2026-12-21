"""Pydantic v2 models and fail-closed schema validation for capguard-lock.json."""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

SCHEMA_VERSION_RE = re.compile(r"^(?P<major>[0-9]+)\.(?P<minor>[0-9]+)$")
SHA256_HASH_RE = re.compile(r"^sha256-[0-9a-f]{64}$")
INTEGRITY_HASH_RE = re.compile(r"^sha(256|512)-[A-Za-z0-9+/=_-]+$")
PACKAGE_KEY_RE = re.compile(r"^(@[a-z0-9._-]+/)?[a-zA-Z0-9._-]+@[^\s]+$")

DynamicCodeFlag = Literal[
    "eval",
    "exec",
    "ctypes",
    "importlib",
    "new_function",
    "native_addon",
]


class SchemaValidationError(ValueError):
    """Raised when a lockfile violates SCHEMA_SPEC.md structure or constraints."""


class SchemaVersionError(SchemaValidationError):
    """Raised when schema_version has an unsupported major version."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


def _reject_none_list(value: Any, field_name: str) -> Any:
    if value is None:
        raise ValueError(f"{field_name} must be an array, not null")
    return value


def _validate_non_empty_unique_str_list(
    values: list[str],
    *,
    forbidden: set[str] | None = None,
) -> list[str]:
    seen: set[str] = set()
    for item in values:
        if not item:
            raise ValueError("array items must be non-empty strings")
        if forbidden and item in forbidden:
            raise ValueError(f"forbidden wildcard/root target: {item!r}")
        if item in seen:
            raise ValueError(f"duplicate item in array: {item!r}")
        seen.add(item)
    return values


class SourceInfo(_StrictModel):
    registry: str = Field(min_length=1)
    resolved_url: str = Field(min_length=1)
    integrity_hash: str | None = None

    @field_validator("integrity_hash")
    @classmethod
    def _validate_integrity_hash(cls, value: str | None) -> str | None:
        if value is not None and not INTEGRITY_HASH_RE.match(value):
            raise ValueError(f"invalid integrity_hash format: {value!r}")
        return value


class EnvReadCapability(_StrictModel):
    allow: list[str]
    deny_sensitive: bool = True

    @field_validator("allow", mode="before")
    @classmethod
    def _reject_null_allow(cls, value: Any) -> Any:
        return _reject_none_list(value, "env_read.allow")

    @field_validator("allow")
    @classmethod
    def _validate_allow(cls, value: list[str]) -> list[str]:
        return _validate_non_empty_unique_str_list(value, forbidden={"*"})


class NetworkCapability(_StrictModel):
    enabled: bool
    allow_hosts: list[str]

    @field_validator("allow_hosts", mode="before")
    @classmethod
    def _reject_null_hosts(cls, value: Any) -> Any:
        return _reject_none_list(value, "network.allow_hosts")

    @field_validator("allow_hosts")
    @classmethod
    def _validate_hosts(cls, value: list[str]) -> list[str]:
        return _validate_non_empty_unique_str_list(value, forbidden={"*"})

    @model_validator(mode="after")
    def _check_disabled_empty(self) -> NetworkCapability:
        if not self.enabled and self.allow_hosts:
            raise ValueError("network.allow_hosts must be [] when network.enabled is false")
        return self


class SubprocessCapability(_StrictModel):
    enabled: bool
    allow_executables: list[str]

    @field_validator("allow_executables", mode="before")
    @classmethod
    def _reject_null_executables(cls, value: Any) -> Any:
        return _reject_none_list(value, "subprocess.allow_executables")

    @field_validator("allow_executables")
    @classmethod
    def _validate_executables(cls, value: list[str]) -> list[str]:
        return _validate_non_empty_unique_str_list(value, forbidden={"*"})

    @model_validator(mode="after")
    def _check_disabled_empty(self) -> SubprocessCapability:
        if not self.enabled and self.allow_executables:
            raise ValueError(
                "subprocess.allow_executables must be [] when subprocess.enabled is false"
            )
        return self


class Capabilities(_StrictModel):
    fs_read: list[str]
    fs_write: list[str]
    env_read: EnvReadCapability
    network: NetworkCapability
    subprocess: SubprocessCapability

    @field_validator("fs_read", "fs_write", mode="before")
    @classmethod
    def _reject_null_fs(cls, value: Any, info: Any) -> Any:
        return _reject_none_list(value, info.field_name)

    @field_validator("fs_read", "fs_write")
    @classmethod
    def _validate_fs_paths(cls, value: list[str]) -> list[str]:
        return _validate_non_empty_unique_str_list(value, forbidden={"*", "/"})


class ApprovalInfo(_StrictModel):
    status: Literal["auto-baseline", "approved", "blocked"]
    approved_at: str | None
    approved_by_note: str | None
    reason: str

    @field_validator("approved_at")
    @classmethod
    def _validate_approved_at(cls, value: str | None) -> str | None:
        if value is not None:
            _parse_iso_datetime(value, "approval.approved_at")
        return value


class PackageEntry(_StrictModel):
    direct: bool
    source: SourceInfo
    install_scripts_detected: list[str]
    dynamic_code_flags: list[DynamicCodeFlag]
    capabilities: Capabilities
    approval: ApprovalInfo

    @field_validator("install_scripts_detected", "dynamic_code_flags", mode="before")
    @classmethod
    def _reject_null_arrays(cls, value: Any, info: Any) -> Any:
        return _reject_none_list(value, info.field_name)

    @field_validator("install_scripts_detected")
    @classmethod
    def _validate_install_scripts(cls, value: list[str]) -> list[str]:
        return _validate_non_empty_unique_str_list(value)

    @field_validator("dynamic_code_flags")
    @classmethod
    def _validate_dynamic_flags(cls, value: list[DynamicCodeFlag]) -> list[DynamicCodeFlag]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate item in dynamic_code_flags")
        return value


class Lockfile(_StrictModel):
    schema_version: str
    generated_at_utc: str
    ecosystem: Literal["python", "node", "mixed"]
    project_root_hash: str
    packages: dict[str, PackageEntry]

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        match = SCHEMA_VERSION_RE.match(value)
        if not match:
            raise ValueError(f"malformed schema_version: {value!r}")
        if int(match.group("major")) != 1:
            raise SchemaVersionError(f"unsupported schema_version major: {value!r}")
        return value

    @field_validator("generated_at_utc")
    @classmethod
    def _validate_generated_at(cls, value: str) -> str:
        _parse_iso_datetime(value, "generated_at_utc")
        return value

    @field_validator("project_root_hash")
    @classmethod
    def _validate_project_root_hash(cls, value: str) -> str:
        if not SHA256_HASH_RE.match(value):
            raise ValueError(f"invalid project_root_hash: {value!r}")
        return value

    @field_validator("packages")
    @classmethod
    def _validate_package_keys(cls, value: dict[str, PackageEntry]) -> dict[str, PackageEntry]:
        for key in value:
            if not PACKAGE_KEY_RE.match(key):
                raise ValueError(f"invalid package key {key!r}; expected name@version")
        return value


def _parse_iso_datetime(value: str, field_name: str) -> datetime:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 datetime for {field_name}: {value!r}") from exc


def parse_lockfile(raw: str | bytes | dict[str, Any]) -> Lockfile:
    """Parse and fail-closed validate a capguard-lock.json payload."""
    if isinstance(raw, (str, bytes)):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SchemaValidationError(f"invalid JSON in lockfile: {exc}") from exc
    elif isinstance(raw, dict):
        data = raw
    else:
        raise SchemaValidationError("lockfile payload must be JSON text or a mapping")

    if not isinstance(data, dict):
        raise SchemaValidationError("lockfile root must be a JSON object")

    raw_version = data.get("schema_version")
    if not isinstance(raw_version, str):
        raise SchemaValidationError("missing or non-string schema_version")
    match = SCHEMA_VERSION_RE.match(raw_version)
    if not match:
        raise SchemaValidationError(f"malformed schema_version: {raw_version!r}")

    major = int(match.group("major"))
    minor = int(match.group("minor"))
    if major != 1:
        raise SchemaVersionError(f"unsupported schema_version: {raw_version!r}")

    try:
        if minor > 0:
            print(
                f"capguard: warning: reading schema_version {raw_version}; "
                "ignoring unrecognized optional keys",
                file=sys.stderr,
            )
            return Lockfile.model_validate(data, extra="ignore")
        return Lockfile.model_validate(data)
    except SchemaVersionError:
        raise
    except ValidationError as exc:
        raise SchemaValidationError(str(exc)) from exc
