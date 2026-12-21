"""Hardcoded sensitivity classification tiers and regexes (POLICY_RULES.md)."""

from __future__ import annotations

import hashlib
import posixpath
import re
from pathlib import Path
from typing import Literal

Severity = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

SEVERITY_RANK: dict[Severity, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SENSITIVE_ENV_RE = re.compile(
    r"(?i)(SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|APIKEY|PRIVATE_KEY|"
    r"ACCESS_KEY|AUTH|CREDENTIAL|JWT|DATABASE_URL|DB_PASS|AWS_|STRIPE_|"
    r"OPENAI_|GITHUB_TOKEN|NPM_TOKEN)"
)

MEDIUM_ENV_KEYS = frozenset({"NODE_ENV", "TZ", "LANG", "PORT", "DEBUG"})

_CRITICAL_FS_BASENAMES = frozenset({".pypirc", ".npmrc", "id_rsa", "id_ed25519"})
_CRITICAL_FS_PATH_PARTS = ("/.ssh/", "/.aws/", "/.kube/", "/etc/shadow", "/etc/passwd")
_CRITICAL_FS_SUFFIXES = (".pem", ".key")


def max_severity(a: Severity, b: Severity) -> Severity:
    return a if SEVERITY_RANK[a] >= SEVERITY_RANK[b] else b


def classify_fs_target(target: str, *, is_write: bool = False) -> Severity:
    """Classify a filesystem target into LOW, MEDIUM, HIGH, or CRITICAL."""
    norm = target.replace("\\", "/").lower()
    basename = posixpath.basename(norm)

    if (
        basename == ".env"
        or basename.startswith(".env.")
        or basename in _CRITICAL_FS_BASENAMES
        or norm.endswith(_CRITICAL_FS_SUFFIXES)
        or any(part in norm for part in _CRITICAL_FS_PATH_PARTS)
    ):
        return "CRITICAL"

    if (
        norm.startswith("/tmp/")
        or norm.startswith("./tmp/")
        or "site-packages/" in norm
        or "node_modules/" in norm
    ):
        return "LOW"

    return "HIGH" if is_write else "MEDIUM"


def classify_env_key(key: str, *, deny_sensitive: bool = True) -> Severity:
    """Classify an environment variable key into MEDIUM, HIGH, or CRITICAL."""
    if deny_sensitive and SENSITIVE_ENV_RE.search(key):
        return "CRITICAL"
    if key in MEDIUM_ENV_KEYS:
        return "MEDIUM"
    return "HIGH"


def classify_dynamic_flag(flag: str) -> Severity:
    """Classify a dynamic code flag into HIGH or CRITICAL."""
    if flag in {"ctypes", "native_addon"}:
        return "CRITICAL"
    return "HIGH"


def compute_project_root_hash(root: Path) -> str:
    """Compute deterministic sha256-<64-hex> hash of normalized workspace path + manifests."""
    hasher = hashlib.sha256()
    hasher.update(root.resolve().as_posix().encode("utf-8"))
    for manifest_name in ("pyproject.toml", "requirements.txt", "package.json"):
        manifest = root / manifest_name
        if manifest.is_file():
            hasher.update(manifest_name.encode("utf-8"))
            hasher.update(manifest.read_bytes())
    return f"sha256-{hasher.hexdigest()}"
