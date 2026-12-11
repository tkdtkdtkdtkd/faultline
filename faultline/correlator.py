from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel

from faultline.models import Severity
from faultline.storage import StorageEngine
from faultline.anomaly import MetricAnomaly
from faultline.tracer import get_tracer


class CorrelatedEvidence(BaseModel):
    window_start: datetime
    window_end: datetime
    primary_service: str
    anomalies: List[MetricAnomaly]
    correlated_deployments: List[Dict[str, Any]]
    error_logs: List[Dict[str, Any]]
    correlated_trace_ids: List[str]
    affected_services: List[str]


class IncidentCorrelator:
    def __init__(self, storage: StorageEngine):
        self.storage = storage

    def correlate(
        self,
        primary_service: str,
        anomaly_time: datetime,
        lookback_minutes: int = 15,
        lookahead_minutes: int = 5,
        service_dependencies: Optional[Dict[str, List[str]]] = None,
    ) -> CorrelatedEvidence:
        tracer = get_tracer()
        if tracer:
            with tracer.span(
                "IncidentCorrelator.correlate",
                {
                    "primary_service": primary_service,
                    "anomaly_time": anomaly_time.isoformat(),
                    "lookback_minutes": lookback_minutes,
                    "lookahead_minutes": lookahead_minutes,
                    "service_dependencies": service_dependencies or {},
                },
            ):
                return self._correlate_impl(
                    primary_service, anomaly_time, lookback_minutes, lookahead_minutes, service_dependencies, tracer
                )
        return self._correlate_impl(
            primary_service, anomaly_time, lookback_minutes, lookahead_minutes, service_dependencies, None
        )

    def _correlate_impl(
        self,
        primary_service: str,
        anomaly_time: datetime,
        lookback_minutes: int,
        lookahead_minutes: int,
        service_dependencies: Optional[Dict[str, List[str]]],
        tracer: Any,
    ) -> CorrelatedEvidence:
        if anomaly_time.tzinfo is None:
            anomaly_time = anomaly_time.replace(tzinfo=timezone.utc)

        window_start = anomaly_time - timedelta(minutes=lookback_minutes)
        window_end = anomaly_time + timedelta(minutes=lookahead_minutes)

        related_services = {primary_service}
        if service_dependencies and primary_service in service_dependencies:
            related_services.update(service_dependencies[primary_service])

        # Gather deployments within time window across target services
        all_deploys: List[Dict[str, Any]] = []
        for svc in sorted(related_services):
            svc_deploys = self.storage.query_deployments(
                service_id=svc,
                start_time=window_start,
                end_time=window_end,
            )
            all_deploys.extend(svc_deploys)

        # Gather errors across target services
        error_logs: List[Dict[str, Any]] = []
        for svc in sorted(related_services):
            logs = self.storage.query_logs(
                service_id=svc,
                severity=Severity.ERROR,
                start_time=window_start,
                end_time=window_end,
                limit=100,
            )
            error_logs.extend(logs)

        # Extract shared trace IDs from error events
        trace_ids = sorted(
            list(
                {
                    log["trace_id"]
                    for log in error_logs
                    if log.get("trace_id")
                }
            )
        )

        # If we have trace IDs, expand error log collection to capture any cross-service hops
        if tracer:
            tracer.record_branch(
                "trace_id_expansion",
                f"bool(trace_ids) ({len(trace_ids)} traces)",
                bool(trace_ids),
                {"trace_ids_count": len(trace_ids), "initial_error_logs": len(error_logs)},
            )
        if trace_ids:
            for tid in trace_ids[:10]:
                trace_logs = self.storage.query_logs(trace_id=tid, limit=50)
                for tl in trace_logs:
                    if tl["severity"] in (Severity.ERROR.value, Severity.CRITICAL.value):
                        if tl not in error_logs:
                            error_logs.append(tl)
                            related_services.add(tl["service_id"])

        affected_services = sorted(list(related_services))

        return CorrelatedEvidence(
            window_start=window_start,
            window_end=window_end,
            primary_service=primary_service,
            anomalies=[],
            correlated_deployments=all_deploys,
            error_logs=error_logs,
            correlated_trace_ids=trace_ids,
            affected_services=affected_services,
        )
