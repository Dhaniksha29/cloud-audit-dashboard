"""Flag a metric reading that is far from the container's recent history."""

from datetime import datetime, timezone
import statistics

# A point this many standard deviations from the baseline is worth an alert.
Z_THRESHOLD = 2.5


def detect_anomaly(values: list[float], container_name: str, metric_type: str) -> dict | None:
    """Z-score the latest value against the earlier samples.

    Returns an alert dict when abs(z) > 2.5. Returns None when there is not
    enough history, the baseline never varies, or the point is inside the band.
    `values` is oldest-first; the last item is the reading under test.
    """
    z_score, current = _latest_z_score(values)
    if z_score is None or abs(z_score) <= Z_THRESHOLD:
        return None
    direction = "high" if z_score > 0 else "low"
    return {
        "container_name": container_name,
        "metric_type": metric_type,
        "value": current,
        "z_score": round(z_score, 4),
        "message": (
            f"{container_name} {metric_type} is unusually {direction}: "
            f"{current:.2f} (z-score {z_score:.2f})."
        ),
        "timestamp": datetime.now(timezone.utc),
    }


def _latest_z_score(values: list[float]) -> tuple[float | None, float]:
    """(z-score, latest value). z-score is None for a short or flat baseline.

    The current point is left out of the mean and spread so it cannot hide itself.
    Two prior points are the minimum that can show a real spread.
    """
    if len(values) < 3:
        return None, values[-1] if values else 0.0
    current = float(values[-1])
    history = [float(value) for value in values[:-1]]
    spread = statistics.pstdev(history)
    if spread == 0:
        return None, current
    return (current - statistics.mean(history)) / spread, current
