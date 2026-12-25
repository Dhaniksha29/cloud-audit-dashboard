"""SQLite tables for container metrics, audit findings, and anomaly alerts."""

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Shared metadata so every table is created from one registry."""


def utcnow() -> datetime:
    """Current UTC time. Passed as a callable so each insert gets its own stamp."""
    return datetime.now(timezone.utc)


class ContainerMetric(Base):
    """One CPU and memory sample taken from a running container."""

    __tablename__ = "container_metrics"

    id: Mapped[int] = mapped_column(primary_key=True)
    container_id: Mapped[str] = mapped_column(String(128), index=True)
    container_name: Mapped[str] = mapped_column(String(255), index=True)
    cpu_percent: Mapped[float] = mapped_column(Float)
    memory_mb: Mapped[float] = mapped_column(Float)
    memory_limit_mb: Mapped[float] = mapped_column(Float)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditFinding(Base):
    """A security, cost, or config issue recorded for one container.

    severity is CRITICAL, WARNING, or HEALTHY.
    category is Security, Cost, or Config.
    """

    __tablename__ = "audit_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    container_name: Mapped[str] = mapped_column(String(255), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(16))
    issue: Mapped[str] = mapped_column(String(500))
    remediation_cmd: Mapped[str] = mapped_column(String(500))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AnomalyAlert(Base):
    """A metric reading that sits far from that container's recent average."""

    __tablename__ = "anomaly_alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    container_name: Mapped[str] = mapped_column(String(255), index=True)
    metric_type: Mapped[str] = mapped_column(String(32))
    value: Mapped[float] = mapped_column(Float)
    z_score: Mapped[float] = mapped_column(Float)
    message: Mapped[str] = mapped_column(String(500))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
