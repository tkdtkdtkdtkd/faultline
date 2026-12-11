# faultline — Evidence-Driven Incident Investigation Assistant

`faultline` correlates application logs, metrics, deployment events, and error traces to generate evidence-backed incident investigations.

Rather than summarizing ungrounded log dumps with an LLM, `faultline` runs deterministic statistical anomaly detection and joins cross-service telemetry across deployment windows first. When synthesis is requested, every hypothesis and diagnostic step must cite concrete evidence IDs verified against the underlying telemetry.

## System Architecture

```
Telemetry Ingestion (Logs, Metrics, Deployments)
                     │
                     ▼
       Storage & Indexing Engine (SQLite / WAL)
                     │
          ┌──────────┴──────────┐
          ▼                     ▼
Statistical Anomaly     Incident Correlator
(Rolling Z-Scores)      (Time Window & Trace Joins)
          │                     │
          └──────────┬──────────┘
                     ▼
          Correlated Evidence Context
                     │
          ┌──────────┴──────────┐
          ▼                     ▼
Historical Retrieval     Evidence-Grounded Investigation
(Lexical / Jaccard)      (Strict schema & citation validation)
                                │
                                ▼
                   Investigation Dashboard UI
```

## Engineering Checklist & Measured Benchmarks

Benchmark ran locally on Apple Silicon (M-series, Python 3.14):

| Metric | Measured Value | Target |
| :--- | :--- | :--- |
| **Ingestion Throughput** | ~171,000 events/sec | > 50,000 events/sec |
| **Anomaly Detection Latency** | 0.40 ms | < 10 ms |
| **Correlation Latency** | 3.68 ms | < 25 ms |
| **Past Incident Retrieval Latency** | 0.17 ms | < 5 ms |
| **Investigation Latency** | 0.13 ms | < 20 ms (deterministic mode) |
| **Citation Coverage** | 100.0% | 100% |

## Quickstart

### 1. Setup environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run tests and benchmarks
```bash
PYTHONPATH=. pytest tests/
PYTHONPATH=. python benchmarks/benchmark.py
```

### 3. Launch dashboard & API
```bash
PYTHONPATH=. uvicorn faultline.server:app --reload --port 8000
```
Open [http://localhost:8000](http://localhost:8000) in your browser:
1. Click **Seed Synthetic Incident** to inject a simulated deployment regression and cascade timeout.
2. Click **Run Investigation** to review the correlated evidence, timeline, hypotheses, and citation tags.
