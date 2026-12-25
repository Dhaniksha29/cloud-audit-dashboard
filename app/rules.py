"""Turn raw findings into a 0–100 score, a letter grade, and a one-line fix."""

# Points removed for each finding. HEALTHY does not change the score.
CRITICAL_PENALTY = 20
WARNING_PENALTY = 5


def grade_findings(findings: list[dict]) -> dict:
    """Score the findings, map A–F, and copy each row with a plain-English fix.

    Start at 100. Subtract 20 for every CRITICAL and 5 for every WARNING.
    The score never drops below 0.
    Grades: A >= 90, B >= 80, C >= 70, D >= 60, otherwise F.
    """
    score = 100
    annotated = []
    for finding in findings:
        score -= _penalty(finding.get("severity", ""))
        annotated.append(_with_fix(finding))
    score = max(0, min(100, score))
    return {"score": score, "grade": _grade(score), "findings": annotated}


def _penalty(severity: str) -> int:
    """How many points this severity removes from a perfect score."""
    if severity == "CRITICAL":
        return CRITICAL_PENALTY
    if severity == "WARNING":
        return WARNING_PENALTY
    return 0


def _grade(score: int) -> str:
    """Map a clamped 0–100 score onto a single letter."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _with_fix(finding: dict) -> dict:
    """Return a copy that includes remediation_cmd. The input dict is left as-is."""
    updated = dict(finding)
    updated["remediation_cmd"] = _fix_command(finding)
    return updated


def _fix_command(finding: dict) -> str:
    """One plain-English command for the rule the scanner attached."""
    name = finding.get("container_name") or "the container"
    rule = finding.get("rule")
    if rule == "root":
        return f"Rebuild {name} with a non-root user: add `USER 1000` to its Dockerfile and redeploy."
    if rule == "sensitive_port":
        ports = ", ".join(str(port) for port in finding.get("ports") or []) or "the sensitive ports"
        return (
            f"Stop publishing {ports} on {name} to 0.0.0.0; "
            f"bind them to 127.0.0.1 or drop the port mapping."
        )
    if rule == "image_tag":
        return f"Redeploy {name} with a pinned image tag such as repo:1.2.3 instead of :latest or a bare name."
    if rule == "low_memory":
        return f"Lower the memory limit on {name}; it is using under 5% of the RAM reserved for it."
    if finding.get("severity") == "HEALTHY":
        return f"No change needed for {name}."
    return f"Review {name} and remove the reported {finding.get('category') or 'audit'} issue."
