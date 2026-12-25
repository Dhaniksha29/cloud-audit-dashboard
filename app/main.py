"""FastAPI server: periodic Docker scans, saved to SQLite, read by the dashboard."""

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.anomaly import detect_anomaly
from app.database import SessionLocal, get_db, init_db
from app.models import AnomalyAlert, AuditFinding, ContainerMetric
from app.rules import grade_findings
from app.scanner import scan_running_containers

logger = logging.getLogger(__name__)

# How often the background task inspects running containers.
SCAN_INTERVAL_SECONDS = 20
# Chart window: newest samples kept in the metrics response.
METRIC_HISTORY = 30
# Same cap for anomaly rows returned alongside that window.
ALERT_HISTORY = 30
INDEX = Path(__file__).resolve().parent.parent / "static" / "index.html"

# One scan at a time so a manual POST cannot overlap the background task.
_scan_lock = asyncio.Lock()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create tables, scan once, then keep scanning every 20 seconds."""
    init_db()
    stop = asyncio.Event()
    ready = asyncio.Event()
    task = asyncio.create_task(_scan_loop(stop, ready))
    # Wait until the first attempt finishes so the first request sees a snapshot.
    await ready.wait()
    yield
    stop.set()
    await task


app = FastAPI(title="Cloud Audit Dashboard", lifespan=lifespan)


async def _scan_loop(stop: asyncio.Event, ready: asyncio.Event) -> None:
    """Scan immediately, then again every SCAN_INTERVAL_SECONDS until shutdown."""
    first_pass = True
    while not stop.is_set():
        try:
            await _run_scan_once()
        except Exception:
            logger.exception("container scan failed")
        finally:
            if first_pass:
                ready.set()
                first_pass = False
        try:
            # Returns early when shutdown sets `stop`, instead of waiting out the interval.
            await asyncio.wait_for(stop.wait(), timeout=SCAN_INTERVAL_SECONDS)
        except TimeoutError:
            continue
        return


async def _run_scan_once() -> None:
    """Run the blocking Docker scan off the event loop."""
    async with _scan_lock:
        await asyncio.to_thread(persist_scan)


def persist_scan() -> None:
    """Inspect containers and commit metrics, findings, and anomaly alerts."""
    db = SessionLocal()
    try:
        _write_scan(db, scan_running_containers())
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _write_scan(db: Session, samples: list[dict]) -> None:
    """Store one scan. Every row shares `scanned_at` so 'latest' is one snapshot."""
    scanned_at = datetime.now(timezone.utc)
    findings: list[dict] = []
    for sample in samples:
        _save_metric(db, sample, scanned_at)
        _save_anomalies(db, sample, scanned_at)
        findings.extend(sample.get("findings") or [])
    for finding in grade_findings(findings)["findings"]:
        _save_finding(db, finding, scanned_at)


def _save_metric(db: Session, sample: dict, scanned_at: datetime) -> None:
    """Insert the CPU and memory sample for one container."""
    db.add(
        ContainerMetric(
            container_id=sample["container_id"],
            container_name=sample["container_name"],
            cpu_percent=sample["cpu_percent"],
            memory_mb=sample["memory_mb"],
            memory_limit_mb=sample["memory_limit_mb"],
            timestamp=scanned_at,
        )
    )


def _save_anomalies(db: Session, sample: dict, scanned_at: datetime) -> None:
    """Alert when this sample is far from the container's earlier readings."""
    name = sample["container_name"]
    for metric_type, value in (
        ("cpu_percent", sample["cpu_percent"]),
        ("memory_mb", sample["memory_mb"]),
    ):
        # History comes from older rows. The new value is appended in memory.
        history = _recent_values(db, name, metric_type)
        alert = detect_anomaly(history + [value], name, metric_type)
        if alert is None:
            continue
        db.add(
            AnomalyAlert(
                container_name=alert["container_name"],
                metric_type=alert["metric_type"],
                value=alert["value"],
                z_score=alert["z_score"],
                message=alert["message"],
                timestamp=scanned_at,
            )
        )


def _recent_values(db: Session, container_name: str, metric_type: str) -> list[float]:
    """Oldest-first values already stored for this container and metric."""
    column = ContainerMetric.cpu_percent if metric_type == "cpu_percent" else ContainerMetric.memory_mb
    rows = (
        db.query(column)
        .filter(ContainerMetric.container_name == container_name)
        .order_by(ContainerMetric.timestamp.desc())
        .limit(METRIC_HISTORY)
        .all()
    )
    return [value for (value,) in reversed(rows)]


def _save_finding(db: Session, finding: dict, scanned_at: datetime) -> None:
    """Insert one graded finding, including the one-line fix from rules.py."""
    db.add(
        AuditFinding(
            container_name=finding["container_name"],
            severity=finding["severity"],
            category=finding["category"],
            issue=finding["issue"],
            remediation_cmd=finding["remediation_cmd"],
            timestamp=scanned_at,
        )
    )


def _latest_metrics(db: Session) -> list[ContainerMetric]:
    """Rows from the newest scan. An empty database returns an empty list."""
    newest = db.query(ContainerMetric).order_by(ContainerMetric.timestamp.desc()).first()
    if newest is None:
        return []
    return (
        db.query(ContainerMetric)
        .filter(ContainerMetric.timestamp == newest.timestamp)
        .order_by(ContainerMetric.container_name)
        .all()
    )


def _findings_for_snapshot(db: Session, scanned_at: datetime | None) -> list[AuditFinding]:
    """Findings written by the same scan as the latest metrics."""
    if scanned_at is None:
        return []
    rows = db.query(AuditFinding).filter(AuditFinding.timestamp == scanned_at).all()
    order = {"CRITICAL": 0, "WARNING": 1, "HEALTHY": 2}
    return sorted(rows, key=lambda row: (order.get(row.severity, 9), row.container_name, row.issue))


def build_overview(db: Session) -> dict:
    """Grade, counts, and memory totals for the newest scan."""
    metrics = _latest_metrics(db)
    scanned_at = metrics[0].timestamp if metrics else None
    findings = _findings_for_snapshot(db, scanned_at)
    # Score from severities only. Remediation text is already stored on each row.
    graded = grade_findings(
        [{"severity": row.severity, "container_name": row.container_name} for row in findings]
    )
    return {
        "grade": graded["grade"],
        "score": graded["score"],
        "running_containers": len(metrics),
        "critical_count": sum(row.severity == "CRITICAL" for row in findings),
        "warning_count": sum(row.severity == "WARNING" for row in findings),
        "memory_used_mb": round(sum(row.memory_mb for row in metrics), 2),
        "memory_allocated_mb": round(sum(row.memory_limit_mb for row in metrics), 2),
    }


def _metric_dict(row: ContainerMetric) -> dict:
    """JSON shape for one stored sample."""
    return {
        "container_id": row.container_id,
        "container_name": row.container_name,
        "cpu_percent": row.cpu_percent,
        "memory_mb": row.memory_mb,
        "memory_limit_mb": row.memory_limit_mb,
        "timestamp": row.timestamp.isoformat(),
    }


def _alert_dict(row: AnomalyAlert) -> dict:
    """JSON shape for one anomaly alert."""
    return {
        "container_name": row.container_name,
        "metric_type": row.metric_type,
        "value": row.value,
        "z_score": row.z_score,
        "message": row.message,
        "timestamp": row.timestamp.isoformat(),
    }


def _finding_dict(row: AuditFinding) -> dict:
    """JSON shape for one audit finding."""
    return {
        "container_name": row.container_name,
        "severity": row.severity,
        "category": row.category,
        "issue": row.issue,
        "remediation_cmd": row.remediation_cmd,
        "timestamp": row.timestamp.isoformat(),
    }


@app.get("/", response_class=FileResponse)
def dashboard() -> FileResponse:
    """Serve the dashboard page."""
    return FileResponse(INDEX)


@app.get("/api/overview")
def overview(db: Session = Depends(get_db)) -> dict:
    """A–F grade, finding counts, and memory used versus allocated."""
    return build_overview(db)


@app.get("/api/metrics")
def metrics(
    container: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    """Last 30 readings per container, plus recent anomaly alerts."""
    names = _container_names(db, container)
    history = {
        name: [_metric_dict(row) for row in reversed(_last_readings(db, name))]
        for name in names
    }
    return {"metrics": history, "alerts": [_alert_dict(row) for row in _recent_alerts(db, container)]}


@app.get("/api/findings")
def findings(db: Session = Depends(get_db)) -> dict:
    """Findings from the latest scan, each with its one-line remediation."""
    metrics_now = _latest_metrics(db)
    scanned_at = metrics_now[0].timestamp if metrics_now else None
    rows = _findings_for_snapshot(db, scanned_at)
    return {"findings": [_finding_dict(row) for row in rows]}


@app.post("/api/scan")
async def scan_now(db: Session = Depends(get_db)) -> dict:
    """Run a scan immediately and return the overview that scan produced."""
    try:
        await _run_scan_once()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Docker scan failed.") from exc
    # The request session may have been opened before the write. See the new rows.
    db.expire_all()
    return build_overview(db)


def _container_names(db: Session, container: str | None) -> list[str]:
    """Names to include. A filter that matches nothing stays an empty list."""
    if container is not None:
        return [container]
    rows = db.query(ContainerMetric.container_name).distinct().all()
    return sorted(name for (name,) in rows)


def _last_readings(db: Session, container_name: str) -> list[ContainerMetric]:
    """Up to METRIC_HISTORY newest rows. Caller reverses them to oldest-first."""
    return (
        db.query(ContainerMetric)
        .filter(ContainerMetric.container_name == container_name)
        .order_by(ContainerMetric.timestamp.desc())
        .limit(METRIC_HISTORY)
        .all()
    )


def _recent_alerts(db: Session, container: str | None) -> list[AnomalyAlert]:
    """Newest alerts, optionally for a single container."""
    query = db.query(AnomalyAlert)
    if container is not None:
        query = query.filter(AnomalyAlert.container_name == container)
    return query.order_by(AnomalyAlert.timestamp.desc()).limit(ALERT_HISTORY).all()
