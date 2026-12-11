import time
from datetime import datetime, timezone
from faultline.anomaly import AnomalyDetector
from faultline.correlator import IncidentCorrelator
from faultline.investigation import InvestigationEngine
from faultline.models import LogEvent, MetricEvent, Severity
from faultline.retrieval import IncidentRetrievalEngine
from faultline.simulator import generate_scenario
from faultline.storage import StorageEngine


def benchmark_ingestion_and_investigation():
    storage = StorageEngine(":memory:")
    now = datetime.now(timezone.utc)

    # 1. Ingestion Throughput Benchmark
    batch_size = 5000
    logs = [
        LogEvent(
            id=f"LOG-{i}",
            timestamp=now,
            service_id="checkout-service",
            severity=Severity.INFO if i % 10 != 0 else Severity.ERROR,
            message=f"Processing transaction payload {i}",
            trace_id=f"trace-{i % 50}",
        )
        for i in range(batch_size)
    ]

    t0 = time.perf_counter()
    storage.insert_logs(logs)
    t_ingest = time.perf_counter() - t0
    ingest_throughput = batch_size / t_ingest

    # 2. Simulator & Correlation Latency Benchmark
    sim_logs, sim_metrics, sim_deploys, sim_inc = generate_scenario(base_time=now)
    storage.insert_logs(sim_logs)
    storage.insert_metrics(sim_metrics)
    storage.insert_deployments(sim_deploys)
    storage.insert_past_incidents(sim_inc)

    detector = AnomalyDetector(z_threshold=3.0, min_baseline_samples=8)
    correlator = IncidentCorrelator(storage)
    retriever = IncidentRetrievalEngine(storage)
    investigator = InvestigationEngine()

    series = storage.query_metric_series("checkout-service", "error_rate_pct")

    t1 = time.perf_counter()
    anomalies = detector.detect_in_series("checkout-service", "error_rate_pct", series)
    t_anomaly = time.perf_counter() - t1

    t2 = time.perf_counter()
    evidence = correlator.correlate("checkout-service", now)
    evidence.anomalies = anomalies
    t_correlate = time.perf_counter() - t2

    t3 = time.perf_counter()
    similar = retriever.search_similar(
        affected_services=evidence.affected_services,
        symptom_tokens=["connection", "pool", "timeout"],
        top_k=2,
    )
    t_retrieval = time.perf_counter() - t3

    t4 = time.perf_counter()
    report = investigator.generate_investigation(
        investigation_id="BENCH-1",
        evidence=evidence,
        similar_incidents=[item[0] for item in similar],
    )
    t_investigate = time.perf_counter() - t4

    print("==================================================")
    print("           FAULTLINE PERFORMANCE BENCHMARK        ")
    print("==================================================")
    print(f"Ingestion Throughput  : {ingest_throughput:,.1f} events/sec ({batch_size} logs in {t_ingest*1000:.2f}ms)")
    print(f"Anomaly Detection Latency: {t_anomaly*1000:.3f} ms")
    print(f"Correlation Latency      : {t_correlate*1000:.3f} ms")
    print(f"Retrieval Latency        : {t_retrieval*1000:.3f} ms")
    print(f"Investigation Latency    : {t_investigate*1000:.3f} ms")
    print(f"Citation Coverage        : {report.citation_coverage * 100:.1f}%")
    print("==================================================")


if __name__ == "__main__":
    benchmark_ingestion_and_investigation()
