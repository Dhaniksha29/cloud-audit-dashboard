# Cloud Audit Dashboard

Real-time Docker security, cost-efficiency, and runtime anomaly monitor built with FastAPI, SQLAlchemy/SQLite, and Chart.js.
It inspects running containers via the Docker socket every 20 seconds, scores cluster posture from A–F, flags statistical CPU/memory spikes, and surfaces one-line remediation commands.

## Screenshots

### Overview & Runtime Telemetry
![Cloud Audit Dashboard — KPI Overview and Telemetry Charts](assets/dashboard-overview.png)

### Anomaly Alerts & Audit Findings
![Cloud Audit Dashboard — Recent Anomaly Alerts and Findings Table](assets/dashboard-findings.png)

## Architecture

```mermaid
flowchart LR
    Socket["Docker Socket\n(/var/run/docker.sock)"] --> Scanner["scanner.py\n(Stats & Misconfig Checks)"]
    Scanner --> Rules["rules.py\n(A-F Grading & Fixes)"]
    Scanner --> Anomaly["anomaly.py\n(Z-Score Detection)"]
    Rules --> DB[("SQLite\n(audit.db)")]
    Anomaly --> DB
    Scanner --> DB
    DB --> API["FastAPI\n(app/main.py)"]
    API --> UI["Chart.js + Tailwind UI\n(static/index.html)"]
```

- **Background scanner loop:** Runs immediately on startup and every 20 seconds inside FastAPI `lifespan` using `asyncio.to_thread` and an `asyncio.Lock` so manual rescans never overlap scheduled scans.
- **Persistent history:** Stores timestamped `container_metrics`, `audit_findings`, and `anomaly_alerts` snapshots in SQLite (persisted to a Docker volume via `DATABASE_URL`).
- **REST API:**
  - `GET /` — Serves the self-contained dashboard UI.
  - `GET /api/overview` — Grade (`A–F`), score (`0–100`), running containers, critical/warning counts, and memory totals.
  - `GET /api/metrics` — Last 30 metric readings per container (optional `?container=` filter) and recent anomaly alerts.
  - `GET /api/findings` — Latest audit findings with severity, category, issue, and copyable `remediation_cmd`.
  - `POST /api/scan` — Triggers an immediate rescan and returns the updated overview.

## Quickstart

**Prerequisites:** Docker with Docker Compose installed and the Docker socket available at `/var/run/docker.sock`.

```bash
docker compose up --build
```

- **Dashboard:** http://localhost:8000
- **Demo target (`demo-web`):** http://localhost:8080

To stop the stack:

```bash
docker compose down
```

### Local Development (without Compose)

```bash
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Defaults to `sqlite:///./audit.db` when `DATABASE_URL` is unset.

## Checks & Scoring

Scores start at **100** and clamp to **0–100** (`CRITICAL`: −20, `WARNING`: −5; grades: `A` ≥ 90, `B` ≥ 80, `C` ≥ 70, `D` ≥ 60, `F` < 60).

| Check | Category | Severity | Rule / Trigger | Remediation |
| --- | --- | --- | --- | --- |
| Running as root | Security | `CRITICAL` | Container `User` is empty, `root`, or UID `0` | Add a non-root `USER` (e.g., `USER 1000`) in the Dockerfile and redeploy |
| Exposed sensitive ports | Security | `CRITICAL` | Ports `22`, `3306`, `5432`, or `27017` bound to `""`, `0.0.0.0`, or `::` | Bind to `127.0.0.1` or remove the host port mapping |
| Floating / untagged image | Config | `WARNING` | Image uses `:latest` or omits a tag (digest pins `@sha256:...` pass) | Pin an explicit version tag (e.g., `repo:1.2.3`) or digest |
| Low memory utilization | Cost | `WARNING` | Explicit `--memory` limit set, with live working set `< 5%` of the limit | Right-size (lower) the container's memory reservation |
| Metric spike / drop | Anomaly | Alert (non-scoring) | Latest CPU % or memory MB has `\|z-score\| > 2.5` vs. up to 30 prior readings | Investigate sudden workload shifts, leaks, or throttling |

## Limitations & Notes

- **Docker socket mount (`:ro`):** `docker-compose.yml` mounts `/var/run/docker.sock:/var/run/docker.sock:ro` strictly for local visibility. Note that a read-only bind mount only prevents replacing the socket file—it does **not** restrict Docker Engine API calls. Both services bind to `127.0.0.1` only; do not expose this stack to untrusted networks or use a raw socket mount in production without a scoped socket proxy (e.g., read-only API filtering) and authentication.
- **Why the initial demo run grades low (`F` / `50`):** The Compose stack intentionally includes `demo-web` (`nginx:latest`), which is unhardened out of the box (runs as `root` with a floating `:latest` tag). The local `auditor` container also runs as `root` from an unpinned local Compose image name, so both containers initially trigger 1 `CRITICAL` + 1 `WARNING` finding each (`100 − 2×20 − 2×5 = 50`).
- **Memory allocation display:** Containers without an explicit `--memory` cap report `memory_limit_mb: 0` so the dashboard does not misreport total host RAM as a container reservation.
- **Single-node SQLite:** Designed as a lightweight single-host portfolio project; multi-host monitoring would require migrating storage to Postgres/TimescaleDB and replacing direct socket access with remote read-only agents.
