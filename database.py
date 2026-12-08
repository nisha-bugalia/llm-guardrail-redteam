import math
import os
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from typing import Optional, Union

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit_logs.db")


def _get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the audit_logs SQLite table if it does not already exist."""
    with closing(_get_connection()) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    status TEXT NOT NULL,
                    blocked_by TEXT,
                    risk_score REAL,
                    reason TEXT,
                    output_redacted INTEGER NOT NULL DEFAULT 0,
                    redacted_categories TEXT NOT NULL DEFAULT '',
                    latency_ms REAL NOT NULL
                )
                """
            )


def log_event(
    prompt: str,
    status: str,
    blocked_by: Optional[str] = None,
    risk_score: Optional[float] = None,
    reason: str = "",
    output_redacted: Union[bool, int] = 0,
    redacted_categories: Optional[Union[list[str], str]] = None,
    latency_ms: float = 0.0,
) -> int:
    """Insert a security audit log entry into audit_logs and return its row ID."""
    timestamp = datetime.now(timezone.utc).isoformat()
    redacted_flag = 1 if output_redacted else 0

    if isinstance(redacted_categories, list):
        categories_str = ",".join(redacted_categories)
    elif redacted_categories is None:
        categories_str = ""
    else:
        categories_str = str(redacted_categories)

    with closing(_get_connection()) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp,
                    prompt,
                    status,
                    blocked_by,
                    risk_score,
                    reason,
                    output_redacted,
                    redacted_categories,
                    latency_ms
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    prompt,
                    status,
                    blocked_by,
                    risk_score,
                    reason,
                    redacted_flag,
                    categories_str,
                    latency_ms,
                ),
            )
            return cursor.lastrowid


def get_recent_logs(limit: int = 50) -> list[dict]:
    """Fetch the most recent audit log records ordered by id DESC."""
    safe_limit = max(1, limit)
    with closing(_get_connection()) as conn:
        rows = conn.execute(
            """
            SELECT
                id,
                timestamp,
                prompt,
                status,
                blocked_by,
                risk_score,
                reason,
                output_redacted,
                redacted_categories,
                latency_ms
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def _compute_percentile(sorted_values: list[float], percentile: float) -> float:
    """Compute linear-interpolated percentile from a pre-sorted list of floats."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)

    k = (len(sorted_values) - 1) * (percentile / 100.0)
    lower = math.floor(k)
    upper = math.ceil(k)
    if lower == upper:
        return round(sorted_values[int(k)], 2)
    interpolated = sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * (k - lower)
    return round(interpolated, 2)


def get_audit_metrics() -> dict:
    """Compute request counts, block distribution, PII redactions, and latency percentiles."""
    init_db()
    with closing(_get_connection()) as conn:
        rows = conn.execute(
            "SELECT status, blocked_by, output_redacted, latency_ms FROM audit_logs"
        ).fetchall()

    total_requests = len(rows)
    blocked_count = 0
    passed_count = 0
    pii_redaction_count = 0
    block_distribution: dict[str, int] = defaultdict(int)
    latencies: list[float] = []
    latencies_by_layer: dict[str, list[float]] = defaultdict(list)

    for row in rows:
        status = row["status"]
        blocked_by = row["blocked_by"]
        latency = float(row["latency_ms"] or 0.0)
        latencies.append(latency)

        if status == "blocked":
            blocked_count += 1
            layer_label = blocked_by or "Unknown Blocker"
            block_distribution[layer_label] += 1
        elif status == "passed":
            passed_count += 1

        if row["output_redacted"]:
            pii_redaction_count += 1

        latency_group = blocked_by if blocked_by else "Passed (Unblocked)"
        latencies_by_layer[latency_group].append(latency)

    sorted_latencies = sorted(latencies)
    avg_latency_ms = round(sum(latencies) / total_requests, 2) if total_requests > 0 else 0.0
    avg_latency_by_layer = {
        layer: round(sum(vals) / len(vals), 2)
        for layer, vals in sorted(latencies_by_layer.items())
    }

    return {
        "total_requests": total_requests,
        "blocked_count": blocked_count,
        "passed_count": passed_count,
        "block_distribution_by_layer": dict(sorted(block_distribution.items())),
        "pii_redaction_count": pii_redaction_count,
        "avg_latency_ms": avg_latency_ms,
        "p50_latency_ms": _compute_percentile(sorted_latencies, 50),
        "p95_latency_ms": _compute_percentile(sorted_latencies, 95),
        "avg_latency_by_layer": avg_latency_by_layer,
    }
