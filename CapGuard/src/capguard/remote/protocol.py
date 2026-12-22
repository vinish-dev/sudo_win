"""Only bounded, typed summaries cross the client boundary."""

from typing import Annotated, Literal

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from capguard.policy.rules import Severity

Command = Literal["scan", "diff", "inspect", "install", "run", "doctor", "ui", "approve"]
Mode = Literal["quick", "standard", "deep"]
Verdict = Literal["PASSED", "REVIEW_REQUIRED", "BLOCKED", "INCONCLUSIVE"]
Finding = Literal[
    "env_read",
    "fs_read",
    "fs_write",
    "network_connect",
    "subprocess_exec",
    "install_script",
    "dynamic_code",
    "native_load",
    "canary_read",
]
Stage = Literal[
    "accepted",
    "resolving",
    "artifact_cache",
    "report_cache",
    "downloading",
    "static",
    "installing",
    "importing",
    "cleaning",
    "complete",
    "failed",
    "busy",
]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
SPEC = r"^[a-zA-Z0-9][a-zA-Z0-9._-]*(==[a-zA-Z0-9][a-zA-Z0-9.!+_-]*)?$"


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Request(Model):
    command: Command
    package: str = Field(default="", max_length=180)
    mode: Mode = "standard"
    fresh: bool = False
    action: Literal["fs_read", "fs_write", "env_read", "network", "subprocess"] | None = None
    target: str = Field(default="", max_length=256, pattern=r"^[a-zA-Z0-9_./:+-]*$")
    confirm_critical: bool = False

    @model_validator(mode="after")
    def check(self):
        import re

        if self.command in ("doctor", "ui"):
            if self.package:
                raise ValueError("No package required")
        else:
            if not re.fullmatch(SPEC, self.package):
                raise ValueError("Expected name or name==version")
            req = Requirement(self.package)
            name = canonicalize_name(req.name, validate=True)
            pins = list(req.specifier)
            self.package = name + ("==" + str(Version(pins[0].version)) if pins else "")
        if self.command == "approve":
            if "==" not in self.package or not self.action or not self.target:
                raise ValueError("Approval requires version, action and target")
        elif self.action or self.target or self.confirm_critical:
            raise ValueError("Unexpected approval fields")
        if self.command in ("scan", "diff"):
            self.mode = "quick"
        if self.command in ("install", "run") and self.mode == "quick":
            raise ValueError("Installation requires a runtime test")
        return self


class Static(Model):
    findings: list[Finding] = Field(max_length=10)
    changes: list[Finding] = Field(max_length=10)
    severity: Severity
    review: bool


class Runtime(Model):
    observed: list[Finding] = Field(max_length=10)
    imports: int = Field(ge=0, le=32)
    outcome: Literal["blocked", "imported", "incomplete", "static_only"]


def inspection_verdict(static: Static, runtime: Runtime) -> Verdict:
    """Preserve the existing exit-code policy, including incomplete coverage."""
    if runtime.outcome == "incomplete":
        return "INCONCLUSIVE"
    if runtime.outcome == "blocked":
        return "BLOCKED"
    if static.review or runtime.observed:
        return "REVIEW_REQUIRED"
    return "PASSED"


class Report(Static, Runtime):
    verdict: Verdict
    package: str = Field(pattern=SPEC, max_length=180)
    digest: Digest
    mode: Mode

    @field_validator("package")
    @classmethod
    def exact(cls, value):
        if "==" not in value:
            raise ValueError("Missing version")
        return value

    @model_validator(mode="after")
    def coverage(self):
        if (self.mode == "quick") != (self.outcome == "static_only"):
            raise ValueError("Inconsistent coverage")
        if self.outcome == "imported" and not self.imports:
            raise ValueError("Missing imports")
        if self.outcome == "blocked" and not self.observed:
            raise ValueError("Missing event")
        if self.verdict != inspection_verdict(self, self):
            raise ValueError("Inconsistent inspection verdict")
        return self


class Event(Model):
    stage: Stage
    # A failed inspection has no trusted report.
    verdict: Literal["INCONCLUSIVE"] | None = None
    report: Report | None = None
    history: list[Report] | None = Field(default=None, max_length=10)
    ready: int | None = Field(default=None, ge=0, le=8)
    approved: bool = False
    elapsed_ms: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def check_failure(self):
        if self.verdict and (self.stage != "failed" or self.report is not None):
            raise ValueError("Unexpected failure verdict")
        return self
