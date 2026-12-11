import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

from faultline.models import DeploymentEvent, IncidentRecord, LogEvent, MetricEvent, Severity


def generate_scenario(
    base_time: datetime,
    service_name: str = "checkout-service",
    dependency_service: str = "payment-gateway",
) -> Tuple[List[LogEvent], List[MetricEvent], List[DeploymentEvent], List[IncidentRecord]]:
    if base_time.tzinfo is None:
        base_time = base_time.replace(tzinfo=timezone.utc)

    logs: List[LogEvent] = []
    metrics: List[MetricEvent] = []
    deploys: List[DeploymentEvent] = []

    # 1. Past historical incidents to seed knowledge retrieval
    past_incidents = [
        IncidentRecord(
            id="INC-2023-01",
            title="Database Connection Pool Exhaustion after release v2.4.0",
            summary="Deploy caused unclosed DB connection leaks leading to pool starvation.",
            affected_services=["checkout-service", "postgres-primary"],
            root_cause_summary="Connection pool exhausted after ORM query leak in checkout flow.",
            resolution_steps=[
                "Roll back release v2.4.0 to v2.3.9",
                "Increase pool size temporarily to 100",
                "Deploy patch with explicit session closing",
            ],
            symptom_tags=["connection timeout", "error rate spike", "latency", "pool"],
            created_at=base_time - timedelta(days=45),
        ),
        IncidentRecord(
            id="INC-2023-02",
            title="Payment Gateway Timeout Outage",
            summary="Upstream third-party payment partner had DNS degradation.",
            affected_services=["payment-gateway", "checkout-service"],
            root_cause_summary="Third-party gateway returned HTTP 504 gateway timeout.",
            resolution_steps=[
                "Enable payment fallback circuit breaker",
                "Reroute traffic to secondary PSP provider",
            ],
            symptom_tags=["timeout", "http 504", "payment", "psp"],
            created_at=base_time - timedelta(days=20),
        ),
    ]

    # 2. Timeline generation: 30 minutes baseline (-30m to 0m)
    # At minute -10: Deploy bad release v2.5.0 on checkout-service
    deploy_time = base_time - timedelta(minutes=10)
    deploys.append(
        DeploymentEvent(
            id=f"DEP-{uuid.uuid4().hex[:8]}",
            timestamp=deploy_time,
            service_id=service_name,
            release_version="v2.5.0",
            environment="production",
            git_commit="e4b2a9c",
            deployed_by="ci-cd-pipeline",
            attributes={"change_summary": "Optimize DB pool reuse"},
        )
    )

    # 3. Baseline traffic from -30m to -10m
    current = base_time - timedelta(minutes=30)
    step = timedelta(minutes=1)

    while current < base_time:
        is_post_deploy = current >= deploy_time

        # Metric values: error rate baseline 0.5% -> after deploy climbs to 18-22%
        if not is_post_deploy:
            err_rate = max(0.0, random.gauss(0.5, 0.1))
            latency = max(20.0, random.gauss(45.0, 5.0))
        else:
            # Anomaly phase
            minutes_since_deploy = (current - deploy_time).total_seconds() / 60.0
            ramp = min(1.0, minutes_since_deploy / 3.0)
            err_rate = float(np_val := (0.5 + ramp * random.uniform(16.0, 20.0)))
            latency = float(45.0 + ramp * random.uniform(300.0, 450.0))

        metrics.append(
            MetricEvent(
                id=f"MET-{uuid.uuid4().hex[:8]}",
                timestamp=current,
                service_id=service_name,
                metric_name="error_rate_pct",
                value=round(err_rate, 2),
                unit="percent",
                release_version="v2.5.0" if is_post_deploy else "v2.4.9",
            )
        )
        metrics.append(
            MetricEvent(
                id=f"MET-{uuid.uuid4().hex[:8]}",
                timestamp=current,
                service_id=service_name,
                metric_name="latency_p99_ms",
                value=round(latency, 2),
                unit="milliseconds",
                release_version="v2.5.0" if is_post_deploy else "v2.4.9",
            )
        )

        # Generate logs for this minute
        if is_post_deploy:
            trace_id = f"trace-{uuid.uuid4().hex[:12]}"
            logs.append(
                LogEvent(
                    id=f"LOG-{uuid.uuid4().hex[:8]}",
                    timestamp=current,
                    service_id=service_name,
                    severity=Severity.ERROR,
                    message="ConnectionPoolTimeoutError: Timeout waiting for connection from pool (limit=20)",
                    trace_id=trace_id,
                    release_version="v2.5.0",
                    attributes={"pool_exhausted": True},
                )
            )
            # Cascade error to dependent service
            logs.append(
                LogEvent(
                    id=f"LOG-{uuid.uuid4().hex[:8]}",
                    timestamp=current + timedelta(seconds=2),
                    service_id=dependency_service,
                    severity=Severity.WARN,
                    message="Downstream checkout-service client request timed out after 3000ms",
                    trace_id=trace_id,
                    release_version="v1.8.2",
                    attributes={"downstream_service": service_name},
                )
            )
        else:
            logs.append(
                LogEvent(
                    id=f"LOG-{uuid.uuid4().hex[:8]}",
                    timestamp=current,
                    service_id=service_name,
                    severity=Severity.INFO,
                    message="Processed checkout payment payload successfully",
                    release_version="v2.4.9",
                )
            )

        current += step

    return logs, metrics, deploys, past_incidents
