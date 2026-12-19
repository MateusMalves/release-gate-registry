import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$")
SHA = re.compile(r"^[0-9a-f]{7,40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class ServiceIn(BaseModel):
    name: str
    description: str = ""
    required_checks: list[str] = Field(default_factory=list)
    min_coverage: float = Field(default=0.0, ge=0, le=100)
    max_open_critical: int = Field(default=0, ge=0)
    max_open_high: int = Field(default=0, ge=0)

    @field_validator("name")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not SLUG.match(v):
            raise ValueError("name must be a lowercase slug")
        return v

    @field_validator("required_checks")
    @classmethod
    def _unique_checks(cls, v: list[str]) -> list[str]:
        if len(v) != len(set(v)):
            raise ValueError("required_checks must not repeat")
        return v


class ServiceOut(BaseModel):
    id: int
    name: str
    description: str
    required_checks: list[str]
    min_coverage: float
    max_open_critical: int
    max_open_high: int
    created_at: datetime

    model_config = {"from_attributes": True}


class BuildIn(BaseModel):
    commit_sha: str
    branch: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=60)
    pipeline_run_id: str = Field(min_length=1, max_length=120)

    @field_validator("commit_sha")
    @classmethod
    def _sha(cls, v: str) -> str:
        v = v.lower()
        if not SHA.match(v):
            raise ValueError("commit_sha must be 7-40 hex chars")
        return v


class BuildOut(BaseModel):
    id: int
    service_id: int
    commit_sha: str
    branch: str
    version: str
    pipeline_run_id: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ArtifactIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    kind: str = Field(min_length=1, max_length=40)
    digest: str
    size_bytes: int = Field(default=0, ge=0)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v: str) -> str:
        v = v.lower()
        if not DIGEST.match(v):
            raise ValueError("digest must be sha256:<64 hex>")
        return v


class ArtifactOut(ArtifactIn):
    id: int
    build_id: int

    model_config = {"from_attributes": True}


class CheckIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["test", "coverage", "lint", "security", "other"] = "other"
    status: Literal["passed", "failed"]
    coverage_percent: float | None = Field(default=None, ge=0, le=100)
    details: str = ""


class CheckOut(CheckIn):
    id: int
    build_id: int

    model_config = {"from_attributes": True}


class VulnerabilityIn(BaseModel):
    cve_id: str = Field(min_length=3, max_length=40)
    package: str = Field(min_length=1, max_length=120)
    severity: Literal["critical", "high", "medium", "low"]
    status: Literal["open", "fixed", "accepted"] = "open"
    fixed_version: str | None = None


class VulnerabilityOut(VulnerabilityIn):
    id: int
    build_id: int

    model_config = {"from_attributes": True}


class ComponentIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=60)
    ecosystem: str = "pypi"
    license: str = ""


class ComponentOut(ComponentIn):
    id: int
    build_id: int

    model_config = {"from_attributes": True}


class GateOut(BaseModel):
    build_id: int
    passed: bool
    reasons: list[str]
    checks_passed: int
    checks_failed: int
    coverage_percent: float | None
    open_critical: int
    open_high: int
    artifacts: int


class PromotionIn(BaseModel):
    build_id: int
    environment: Literal["dev", "staging", "prod"]
    promoted_by: str = Field(min_length=1, max_length=120)
    reason: str = ""


class RollbackIn(BaseModel):
    promoted_by: str = Field(min_length=1, max_length=120)
    reason: str = ""


class PromotionOut(BaseModel):
    id: int
    service_id: int
    build_id: int
    previous_build_id: int | None
    environment: str
    action: str
    promoted_by: str
    reason: str
    created_at: datetime

    model_config = {"from_attributes": True}
