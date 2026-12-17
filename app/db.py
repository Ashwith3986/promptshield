"""SQLite request logging and telemetry storage for PromptShield."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import settings


class RequestLoggerDB:
    """Lightweight SQLite store for PromptShield request logs and telemetry."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or settings.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create request_logs table if it does not already exist."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS request_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL,
                    guard_enabled INTEGER NOT NULL,
                    blocked INTEGER NOT NULL,
                    risk_score REAL NOT NULL,
                    rule_score REAL NOT NULL,
                    ml_score REAL NOT NULL,
                    matched_rules TEXT NOT NULL,
                    output_redacted INTEGER NOT NULL,
                    system_prompt_leaked INTEGER NOT NULL,
                    backend TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    reason TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def log_request(
        self,
        *,
        client_ip: str,
        prompt: str,
        guard_enabled: bool,
        blocked: bool,
        risk_score: float,
        rule_score: float,
        ml_score: float,
        matched_rules: list[str],
        output_redacted: bool,
        system_prompt_leaked: bool,
        backend: str,
        latency_ms: float,
        reason: str,
    ) -> int:
        """Insert a single request audit entry and return its row ID."""
        preview = prompt.replace("\n", " ").strip()[:200]
        digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        ts = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO request_logs (
                    timestamp, client_ip, prompt_preview, prompt_sha256,
                    guard_enabled, blocked, risk_score, rule_score, ml_score,
                    matched_rules, output_redacted, system_prompt_leaked,
                    backend, latency_ms, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    client_ip,
                    preview,
                    digest,
                    int(guard_enabled),
                    int(blocked),
                    float(risk_score),
                    float(rule_score),
                    float(ml_score),
                    json.dumps(matched_rules),
                    int(output_redacted),
                    int(system_prompt_leaked),
                    backend,
                    float(latency_ms),
                    reason,
                ),
            )
            conn.commit()
            return int(cursor.lastrowid or 0)

    def get_logs(self, limit: int = 50, blocked_only: bool = False) -> list[dict[str, Any]]:
        """Retrieve recent request logs ordered newest-first."""
        query = "SELECT * FROM request_logs"
        params: list[Any] = []
        if blocked_only:
            query += " WHERE blocked = 1"
        query += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["guard_enabled"] = bool(item["guard_enabled"])
            item["blocked"] = bool(item["blocked"])
            item["output_redacted"] = bool(item["output_redacted"])
            item["system_prompt_leaked"] = bool(item["system_prompt_leaked"])
            try:
                item["matched_rules"] = json.loads(item["matched_rules"])
            except json.JSONDecodeError:
                item["matched_rules"] = []
            results.append(item)
        return results

    def get_stats(self) -> dict[str, Any]:
        """Compute aggregate statistics from logged requests."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(blocked), 0) AS blocked_requests,
                    COALESCE(SUM(CASE WHEN blocked = 0 THEN 1 ELSE 0 END), 0) AS allowed_requests,
                    COALESCE(AVG(risk_score), 0.0) AS avg_risk_score,
                    COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms,
                    COALESCE(SUM(output_redacted), 0) AS output_redactions,
                    COALESCE(SUM(system_prompt_leaked), 0) AS leakage_detections
                FROM request_logs
                """
            ).fetchone()
        return {
            "total_requests": int(row["total_requests"]),
            "blocked_requests": int(row["blocked_requests"]),
            "allowed_requests": int(row["allowed_requests"]),
            "avg_risk_score": round(float(row["avg_risk_score"]), 4),
            "avg_latency_ms": round(float(row["avg_latency_ms"]), 2),
            "output_redactions": int(row["output_redactions"]),
            "leakage_detections": int(row["leakage_detections"]),
        }

    def clear_logs(self) -> None:
        """Delete all logged requests (used for testing or demo reset)."""
        with self._connect() as conn:
            conn.execute("DELETE FROM request_logs")
            conn.commit()
