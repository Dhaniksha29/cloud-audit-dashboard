"""Inspect running containers for resource use and common misconfigurations."""

from datetime import datetime, timezone

import docker

# Database, SSH, Postgres, and MongoDB. Publishing these on every interface is a critical exposure.
SENSITIVE_PORTS = {22, 3306, 5432, 27017}
# Docker stores "all IPv4 interfaces" as 0.0.0.0. An empty host IP means the same binding.
OPEN_HOSTS = {"", "0.0.0.0", "::"}


def scan_running_containers() -> list[dict]:
    """Return metrics and findings for every container Docker reports as running."""
    client = docker.from_env()
    try:
        running = client.containers.list(filters={"status": "running"})
        return [item for item in (_inspect(container) for container in running) if item]
    finally:
        client.close()


def _inspect(container) -> dict | None:
    """Build one result dict. Skip the container if the stats call fails."""
    try:
        stats = container.stats(stream=False)
    except docker.errors.APIError:
        return None

    name = (container.name or "").lstrip("/")
    memory_mb, limit_mb, limit_bytes = _memory(container, stats)
    return {
        "container_id": container.id,
        "container_name": name,
        "cpu_percent": _cpu_percent(stats),
        "memory_mb": memory_mb,
        "memory_limit_mb": limit_mb,
        "timestamp": datetime.now(timezone.utc),
        "findings": _findings(container, name, memory_mb, limit_bytes),
    }


def _cpu_percent(stats: dict) -> float:
    """CPU percent since the previous sample, using the same formula as `docker stats`."""
    try:
        cpu_delta = (
            stats["cpu_stats"]["cpu_usage"]["total_usage"]
            - stats["precpu_stats"]["cpu_usage"]["total_usage"]
        )
        system_delta = (
            stats["cpu_stats"]["system_cpu_usage"] - stats["precpu_stats"]["system_cpu_usage"]
        )
        online = stats["cpu_stats"].get("online_cpus") or len(
            stats["cpu_stats"]["cpu_usage"].get("percpu_usage") or []
        )
    except (KeyError, TypeError):
        return 0.0
    if cpu_delta <= 0 or system_delta <= 0 or online <= 0:
        return 0.0
    return round((cpu_delta / system_delta) * online * 100.0, 2)


def _memory(container, stats: dict) -> tuple[float, float, int]:
    """Return (used MB, limit MB, limit bytes). Limit bytes are 0 when --memory is unset."""
    mem = stats.get("memory_stats") or {}
    usage = mem.get("usage") or 0
    # Cache is reclaimable, so docker stats leaves it out of the working set.
    cache = (mem.get("stats") or {}).get("inactive_file")
    if cache is None:
        cache = (mem.get("stats") or {}).get("cache") or 0
    usage = max(usage - cache, 0)
    # HostConfig.Memory is the real --memory cap. Stats often report host RAM when no cap is set.
    limit = (container.attrs.get("HostConfig") or {}).get("Memory") or 0
    mb = 1024 * 1024
    return round(usage / mb, 2), round(limit / mb, 2), limit


def _findings(container, name: str, memory_mb: float, limit_bytes: int) -> list[dict]:
    """Collect the four checks. `rule` lets rules.py attach the matching fix later."""
    findings = []
    if _runs_as_root(container):
        findings.append(_finding(name, "CRITICAL", "Security", "root", f"{name} is running as root."))
    open_ports = _open_sensitive_ports(container)
    if open_ports:
        ports = ", ".join(str(port) for port in open_ports)
        findings.append(
            _finding(
                name,
                "CRITICAL",
                "Security",
                "sensitive_port",
                f"{name} exposes sensitive port(s) {ports} on 0.0.0.0.",
                extra={"ports": open_ports},
            )
        )
    image_ref = (container.attrs.get("Config") or {}).get("Image") or ""
    if _tag_is_floating(image_ref):
        findings.append(
            _finding(
                name,
                "WARNING",
                "Config",
                "image_tag",
                f"{name} uses an unpinned or :latest image ({image_ref or 'untagged'}).",
            )
        )
    if _memory_is_wasted(memory_mb, limit_bytes):
        limit_mb = round(limit_bytes / (1024 * 1024), 2)
        findings.append(
            _finding(
                name,
                "WARNING",
                "Cost",
                "low_memory",
                f"{name} uses under 5% of its memory limit ({memory_mb:.2f} MB of {limit_mb:.2f} MB).",
            )
        )
    return findings


def _finding(name: str, severity: str, category: str, rule: str, issue: str, extra: dict | None = None) -> dict:
    """One finding dict. remediation_cmd is filled in by rules.grade_findings."""
    row = {
        "container_name": name,
        "severity": severity,
        "category": category,
        "rule": rule,
        "issue": issue,
        "remediation_cmd": "",
    }
    if extra:
        row.update(extra)
    return row


def _runs_as_root(container) -> bool:
    """An empty user, 'root', or uid 0 means the process runs as root."""
    user = ((container.attrs.get("Config") or {}).get("User") or "").split(":")[0]
    return user in ("", "root", "0")


def _open_sensitive_ports(container) -> list[int]:
    """Sensitive container ports whose host binding is every interface."""
    bindings = (container.attrs.get("NetworkSettings") or {}).get("Ports") or {}
    found = set()
    for key, hosts in bindings.items():
        port = _port_number(key)
        if port not in SENSITIVE_PORTS or not hosts:
            continue
        if any((host.get("HostIp") or "") in OPEN_HOSTS for host in hosts):
            found.add(port)
    return sorted(found)


def _port_number(port_key: str) -> int:
    """'3306/tcp' -> 3306. Unknown keys become 0 so they fail the sensitive-port check."""
    try:
        return int(str(port_key).split("/")[0])
    except ValueError:
        return 0


def _tag_is_floating(image_ref: str) -> bool:
    """True when the image has no tag or the tag is latest. A digest pin is not floating."""
    name = image_ref.split("@", 1)[0]
    # Only the last path segment can hold the tag. A registry port (host:5000/app) is not a tag.
    leaf = name.rsplit("/", 1)[-1]
    if ":" not in leaf:
        # name@sha256:... is pinned by digest. A bare name is not.
        return "@" not in image_ref
    tag = leaf.split(":", 1)[1]
    return tag == "" or tag == "latest"


def _memory_is_wasted(memory_mb: float, limit_bytes: int) -> bool:
    """True when a real limit is set and live usage is under 5% of it."""
    if limit_bytes <= 0:
        return False
    limit_mb = limit_bytes / (1024 * 1024)
    return memory_mb / limit_mb < 0.05
