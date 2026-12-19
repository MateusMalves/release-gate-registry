from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Service(Base):
    __tablename__ = "services"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    # Gate policy lives on the service so each team sets its own bar.
    required_checks: Mapped[list] = mapped_column(JSON, default=list)
    min_coverage: Mapped[float] = mapped_column(Float, default=0.0)
    max_open_critical: Mapped[int] = mapped_column(Integer, default=0)
    max_open_high: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    builds: Mapped[list["Build"]] = relationship(back_populates="service")


class Build(Base):
    __tablename__ = "builds"
    __table_args__ = (
        # A pipeline run registers exactly one build per service; retries
        # of the registration call hit this constraint instead of
        # creating duplicates.
        UniqueConstraint("service_id", "pipeline_run_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    commit_sha: Mapped[str] = mapped_column(String(40), index=True)
    branch: Mapped[str] = mapped_column(String(120))
    version: Mapped[str] = mapped_column(String(60))
    pipeline_run_id: Mapped[str] = mapped_column(String(120))
    # Hash of the registration payload, to tell an idempotent replay
    # (same payload) from a conflicting reuse of the pipeline run id.
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    service: Mapped[Service] = relationship(back_populates="builds")
    artifacts: Mapped[list["Artifact"]] = relationship(
        back_populates="build", cascade="all, delete-orphan"
    )
    checks: Mapped[list["CheckResult"]] = relationship(
        back_populates="build", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="build", cascade="all, delete-orphan"
    )
    components: Mapped[list["Component"]] = relationship(
        back_populates="build", cascade="all, delete-orphan"
    )


class Artifact(Base):
    __tablename__ = "artifacts"
    __table_args__ = (UniqueConstraint("build_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    build_id: Mapped[int] = mapped_column(ForeignKey("builds.id"), index=True)
    name: Mapped[str] = mapped_column(String(160))
    kind: Mapped[str] = mapped_column(String(40))  # image, wheel, tarball...
    digest: Mapped[str] = mapped_column(String(71), index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)

    build: Mapped[Build] = relationship(back_populates="artifacts")


class CheckResult(Base):
    __tablename__ = "check_results"
    __table_args__ = (UniqueConstraint("build_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    build_id: Mapped[int] = mapped_column(ForeignKey("builds.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    kind: Mapped[str] = mapped_column(String(40))  # test, coverage, lint...
    status: Mapped[str] = mapped_column(String(20))  # passed | failed
    coverage_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    details: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    build: Mapped[Build] = relationship(back_populates="checks")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (UniqueConstraint("build_id", "cve_id", "package"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    build_id: Mapped[int] = mapped_column(ForeignKey("builds.id"), index=True)
    cve_id: Mapped[str] = mapped_column(String(40), index=True)
    package: Mapped[str] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    fixed_version: Mapped[str | None] = mapped_column(String(60), nullable=True)

    build: Mapped[Build] = relationship(back_populates="vulnerabilities")


class Component(Base):
    """One SBOM entry: a third-party component inside a build."""

    __tablename__ = "components"
    __table_args__ = (UniqueConstraint("build_id", "name", "version"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    build_id: Mapped[int] = mapped_column(ForeignKey("builds.id"), index=True)
    name: Mapped[str] = mapped_column(String(160), index=True)
    version: Mapped[str] = mapped_column(String(60), index=True)
    ecosystem: Mapped[str] = mapped_column(String(40), default="pypi")
    license: Mapped[str] = mapped_column(String(80), default="")

    build: Mapped[Build] = relationship(back_populates="components")


class Promotion(Base):
    """Append-only deployment history. Current state of an environment is
    its latest promotion row; nothing is ever updated in place."""

    __tablename__ = "promotions"

    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    build_id: Mapped[int] = mapped_column(ForeignKey("builds.id"), index=True)
    previous_build_id: Mapped[int | None] = mapped_column(
        ForeignKey("builds.id"), nullable=True
    )
    environment: Mapped[str] = mapped_column(String(20), index=True)
    action: Mapped[str] = mapped_column(String(20))  # promote | rollback
    promoted_by: Mapped[str] = mapped_column(String(120))
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
