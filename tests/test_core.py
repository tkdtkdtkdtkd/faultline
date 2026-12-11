from datetime import datetime, timezone
import pytest
from faultline.anomaly import AnomalyDetector
from faultline.correlator import IncidentCorrelator
from faultline.models import DeploymentEvent, LogEvent, MetricEvent, Severity
from faultline.retrieval import IncidentRetrievalEngine
from faultline.simulator import generate_scenario
from faultline.storage import StorageEngine


def test_storage_engine_crud():
    storage = StorageEngine(":memory:")
    now = datetime.now(timezone.utc)

    # Ingest log
    storage.insert_logs(
        [
            LogEvent(
                id="log-1",
                timestamp=now,
                service_id="auth-svc",
                severity=Severity.ERROR,
                message="Token expired",
                trace_id="tr-100",
            )
        ]
    )

    logs = storage.query_logs(service_id="auth-svc")
    assert len(logs) == 1
    assert logs[0]["message"] == "Token expired"

    # Ingest metric
    storage.insert_metrics(
        [
            MetricEvent(
                id="met-1",
                timestamp=now,
                service_id="auth-svc",
                metric_name="latency",
                value=42.5,
            )
        ]
    )
    metrics = storage.query_metric_series("auth-svc", "latency")
    assert len(metrics) == 1
    assert metrics[0]["value"] == 42.5
    storage.close()


def test_anomaly_detector_rolling_zscore():
    detector = AnomalyDetector(z_threshold=2.5, min_baseline_samples=10)
    data = []

    # 15 baseline points around 10.0
    for i in range(15):
        data.append(
            {
                "timestamp": f"2026-11-26T10:{i:02d}:00Z",
                "value": 10.0 + (0.1 if i % 2 == 0 else -0.1),
            }
        )

    # Spike point
    data.append({"timestamp": "2026-11-26T10:16:00Z", "value": 55.0})

    anomalies = detector.detect_in_series("test-svc", "cpu_util", data)
    assert len(anomalies) >= 1
    spike = anomalies[0]
    assert spike.direction == "spike"
    assert spike.observed_value == 55.0
    assert spike.z_score > 3.0


def test_incident_correlator_and_retrieval():
    storage = StorageEngine(":memory:")
    now = datetime.now(timezone.utc)
    logs, metrics, deploys, past_inc = generate_scenario(base_time=now)

    storage.insert_logs(logs)
    storage.insert_metrics(metrics)
    storage.insert_deployments(deploys)
    storage.insert_past_incidents(past_inc)

    correlator = IncidentCorrelator(storage)
    evidence = correlator.correlate(
        primary_service="checkout-service",
        anomaly_time=now,
        service_dependencies={"checkout-service": ["payment-gateway"]},
    )

    assert len(evidence.correlated_deployments) == 1
    assert evidence.correlated_deployments[0]["service_id"] == "checkout-service"
    assert len(evidence.error_logs) > 0

    retriever = IncidentRetrievalEngine(storage)
    results = retriever.search_similar(
        affected_services=["checkout-service"],
        symptom_tokens=["connection", "pool", "timeout"],
        top_k=1,
    )
    assert len(results) == 1
    matched_inc, score = results[0]
    assert matched_inc.id == "INC-2023-01"
    assert score > 0.4
    storage.close()
