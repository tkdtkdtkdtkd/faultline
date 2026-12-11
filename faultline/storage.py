import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from faultline.models import DeploymentEvent, IncidentRecord, LogEvent, MetricEvent, Severity
from faultline.tracer import get_tracer


def _normalize_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


class StorageEngine:
    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_tables()

    def _init_tables(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;

                CREATE TABLE IF NOT EXISTS logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    message TEXT NOT NULL,
                    trace_id TEXT,
                    release_version TEXT,
                    attributes TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_logs_service_time ON logs(service_id, timestamp);
                CREATE INDEX IF NOT EXISTS idx_logs_trace ON logs(trace_id);
                CREATE INDEX IF NOT EXISTS idx_logs_severity ON logs(severity);

                CREATE TABLE IF NOT EXISTS metrics (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    metric_name TEXT NOT NULL,
                    value REAL NOT NULL,
                    unit TEXT,
                    release_version TEXT,
                    attributes TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_metrics_query ON metrics(service_id, metric_name, timestamp);

                CREATE TABLE IF NOT EXISTS deployments (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    release_version TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    git_commit TEXT,
                    deployed_by TEXT,
                    attributes TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_deployments_lookup ON deployments(service_id, timestamp);

                CREATE TABLE IF NOT EXISTS past_incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    affected_services TEXT NOT NULL,
                    root_cause_summary TEXT NOT NULL,
                    resolution_steps TEXT NOT NULL,
                    symptom_tags TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def insert_logs(self, logs: List[LogEvent]) -> int:
        records = [
            (
                log.id,
                _normalize_iso(log.timestamp),
                log.service_id,
                log.severity.value,
                log.message,
                log.trace_id,
                log.release_version,
                json.dumps(log.attributes),
            )
            for log in logs
        ]
        sql = """
                INSERT OR REPLACE INTO logs
                (id, timestamp, service_id, severity, message, trace_id, release_version, attributes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """
        t0 = time.perf_counter_ns()
        with self.conn:
            self.conn.executemany(sql, records)
        if tracer := get_tracer():
            tracer.record_sql("logs", "INSERT", sql, len(records), (time.perf_counter_ns() - t0) / 1000.0, len(records))
        return len(records)

    def insert_metrics(self, metrics: List[MetricEvent]) -> int:
        records = [
            (
                m.id,
                _normalize_iso(m.timestamp),
                m.service_id,
                m.metric_name,
                m.value,
                m.unit,
                m.release_version,
                json.dumps(m.attributes),
            )
            for m in metrics
        ]
        sql = """
                INSERT OR REPLACE INTO metrics
                (id, timestamp, service_id, metric_name, value, unit, release_version, attributes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """
        t0 = time.perf_counter_ns()
        with self.conn:
            self.conn.executemany(sql, records)
        if tracer := get_tracer():
            tracer.record_sql("metrics", "INSERT", sql, len(records), (time.perf_counter_ns() - t0) / 1000.0, len(records))
        return len(records)

    def insert_deployments(self, deploys: List[DeploymentEvent]) -> int:
        records = [
            (
                d.id,
                _normalize_iso(d.timestamp),
                d.service_id,
                d.release_version,
                d.environment,
                d.git_commit,
                d.deployed_by,
                json.dumps(d.attributes),
            )
            for d in deploys
        ]
        sql = """
                INSERT OR REPLACE INTO deployments
                (id, timestamp, service_id, release_version, environment, git_commit, deployed_by, attributes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """
        t0 = time.perf_counter_ns()
        with self.conn:
            self.conn.executemany(sql, records)
        if tracer := get_tracer():
            tracer.record_sql("deployments", "INSERT", sql, len(records), (time.perf_counter_ns() - t0) / 1000.0, len(records))
        return len(records)

    def insert_past_incidents(self, incidents: List[IncidentRecord]) -> int:
        records = [
            (
                inc.id,
                inc.title,
                inc.summary,
                json.dumps(inc.affected_services),
                inc.root_cause_summary,
                json.dumps(inc.resolution_steps),
                json.dumps(inc.symptom_tags),
                _normalize_iso(inc.created_at),
            )
            for inc in incidents
        ]
        sql = """
                INSERT OR REPLACE INTO past_incidents
                (id, title, summary, affected_services, root_cause_summary, resolution_steps, symptom_tags, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """
        t0 = time.perf_counter_ns()
        with self.conn:
            self.conn.executemany(sql, records)
        if tracer := get_tracer():
            tracer.record_sql("past_incidents", "INSERT", sql, len(records), (time.perf_counter_ns() - t0) / 1000.0, len(records))
        return len(records)

    def query_logs(
        self,
        service_id: Optional[str] = None,
        severity: Optional[Severity] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        trace_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []

        if service_id:
            clauses.append("service_id = ?")
            params.append(service_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.value)
        if trace_id:
            clauses.append("trace_id = ?")
            params.append(trace_id)
        if start_time:
            clauses.append("timestamp >= ?")
            params.append(_normalize_iso(start_time))
        if end_time:
            clauses.append("timestamp <= ?")
            params.append(_normalize_iso(end_time))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM logs {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        t0 = time.perf_counter_ns()
        cur = self.conn.cursor()
        cur.execute(query, params)
        rows = cur.fetchall()
        if tracer := get_tracer():
            tracer.record_sql("logs", "SELECT", query, len(rows), (time.perf_counter_ns() - t0) / 1000.0, len(params))
        return [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "service_id": r["service_id"],
                "severity": r["severity"],
                "message": r["message"],
                "trace_id": r["trace_id"],
                "release_version": r["release_version"],
                "attributes": json.loads(r["attributes"]),
            }
            for r in rows
        ]

    def query_metric_series(
        self,
        service_id: str,
        metric_name: str,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        clauses = ["service_id = ?", "metric_name = ?"]
        params: List[Any] = [service_id, metric_name]

        if start_time:
            clauses.append("timestamp >= ?")
            params.append(_normalize_iso(start_time))
        if end_time:
            clauses.append("timestamp <= ?")
            params.append(_normalize_iso(end_time))

        query = f"""
            SELECT id, timestamp, value, unit, release_version, attributes
            FROM metrics
            WHERE {' AND '.join(clauses)}
            ORDER BY timestamp ASC
        """
        t0 = time.perf_counter_ns()
        cur = self.conn.cursor()
        cur.execute(query, params)
        rows = cur.fetchall()
        if tracer := get_tracer():
            tracer.record_sql("metrics", "SELECT", query, len(rows), (time.perf_counter_ns() - t0) / 1000.0, len(params))
        return [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "value": r["value"],
                "unit": r["unit"],
                "release_version": r["release_version"],
                "attributes": json.loads(r["attributes"]),
            }
            for r in rows
        ]

    def query_deployments(
        self,
        service_id: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []

        if service_id:
            clauses.append("service_id = ?")
            params.append(service_id)
        if start_time:
            clauses.append("timestamp >= ?")
            params.append(_normalize_iso(start_time))
        if end_time:
            clauses.append("timestamp <= ?")
            params.append(_normalize_iso(end_time))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM deployments {where_sql} ORDER BY timestamp ASC"

        t0 = time.perf_counter_ns()
        cur = self.conn.cursor()
        cur.execute(query, params)
        rows = cur.fetchall()
        if tracer := get_tracer():
            tracer.record_sql("deployments", "SELECT", query, len(rows), (time.perf_counter_ns() - t0) / 1000.0, len(params))
        return [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "service_id": r["service_id"],
                "release_version": r["release_version"],
                "environment": r["environment"],
                "git_commit": r["git_commit"],
                "deployed_by": r["deployed_by"],
                "attributes": json.loads(r["attributes"]),
            }
            for r in rows
        ]

    def list_past_incidents(self) -> List[IncidentRecord]:
        t0 = time.perf_counter_ns()
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM past_incidents ORDER BY created_at DESC")
        rows = cur.fetchall()
        if tracer := get_tracer():
            tracer.record_sql("past_incidents", "SELECT", "SELECT * FROM past_incidents ORDER BY created_at DESC", len(rows), (time.perf_counter_ns() - t0) / 1000.0, 0)
        return [
            IncidentRecord(
                id=r["id"],
                title=r["title"],
                summary=r["summary"],
                affected_services=json.loads(r["affected_services"]),
                root_cause_summary=r["root_cause_summary"],
                resolution_steps=json.loads(r["resolution_steps"]),
                symptom_tags=json.loads(r["symptom_tags"]),
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]

    def get_schema_and_counts(self) -> List[Dict[str, Any]]:
        tables = ["logs", "metrics", "deployments", "past_incidents"]
        result: List[Dict[str, Any]] = []
        cur = self.conn.cursor()
        for t in tables:
            cur.execute(f"PRAGMA table_info({t})")
            cols = [{"name": r["name"], "type": r["type"], "pk": bool(r["pk"])} for r in cur.fetchall()]
            cur.execute(f"SELECT COUNT(*) AS c FROM {t}")
            count = cur.fetchone()["c"]
            result.append({"table": t, "row_count": count, "columns": cols})
        return result

    def close(self) -> None:
        self.conn.close()
