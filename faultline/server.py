from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from faultline.models import DeploymentEvent, IncidentRecord, LogEvent, MetricEvent, Severity
from faultline.storage import StorageEngine
from faultline.anomaly import AnomalyDetector
from faultline.correlator import IncidentCorrelator
from faultline.retrieval import IncidentRetrievalEngine
from faultline.investigation import InvestigationEngine, InvestigationReport
from faultline.simulator import generate_scenario
from faultline.tracer import trace_execution

app = FastAPI(title="faultline API", version="0.1.0")

# Default in-memory engine for local/test usage; can be set via env/config in production
storage = StorageEngine("faultline.db")
detector = AnomalyDetector(z_threshold=3.0, min_baseline_samples=8)
correlator = IncidentCorrelator(storage)
retriever = IncidentRetrievalEngine(storage)
investigator = InvestigationEngine()


class IngestLogsRequest(BaseModel):
    logs: List[LogEvent]


class IngestMetricsRequest(BaseModel):
    metrics: List[MetricEvent]


class IngestDeploymentsRequest(BaseModel):
    deployments: List[DeploymentEvent]


class IngestIncidentsRequest(BaseModel):
    incidents: List[IncidentRecord]


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/api/v1/logs")
def ingest_logs(req: IngestLogsRequest) -> Dict[str, Any]:
    count = storage.insert_logs(req.logs)
    return {"ingested": count}


@app.post("/api/v1/metrics")
def ingest_metrics(req: IngestMetricsRequest) -> Dict[str, Any]:
    count = storage.insert_metrics(req.metrics)
    return {"ingested": count}


@app.post("/api/v1/deployments")
def ingest_deployments(req: IngestDeploymentsRequest) -> Dict[str, Any]:
    count = storage.insert_deployments(req.deployments)
    return {"ingested": count}


@app.post("/api/v1/incidents")
def ingest_past_incidents(req: IngestIncidentsRequest) -> Dict[str, Any]:
    count = storage.insert_past_incidents(req.incidents)
    return {"ingested": count}


@app.post("/api/v1/simulate")
def run_simulation() -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    logs, metrics, deploys, past_inc = generate_scenario(base_time=now)
    storage.insert_logs(logs)
    storage.insert_metrics(metrics)
    storage.insert_deployments(deploys)
    storage.insert_past_incidents(past_inc)
    return {
        "status": "simulation_loaded",
        "logs": len(logs),
        "metrics": len(metrics),
        "deployments": len(deploys),
        "past_incidents": len(past_inc),
    }


@app.get("/api/v1/investigate", response_model=InvestigationReport)
def investigate_service(
    service_id: str = Query(..., description="Service identifier to investigate"),
    metric_name: str = Query("error_rate_pct", description="Metric to inspect for anomalies"),
) -> InvestigationReport:
    # 1. Fetch metric series
    series = storage.query_metric_series(service_id=service_id, metric_name=metric_name)
    if not series:
        raise HTTPException(status_code=404, detail=f"No metric series found for {service_id}:{metric_name}")

    # 2. Run statistical anomaly detection
    anomalies = detector.detect_in_series(
        service_id=service_id,
        metric_name=metric_name,
        data_points=series,
    )

    anomaly_time = (
        anomalies[-1].timestamp
        if anomalies
        else datetime.fromisoformat(series[-1]["timestamp"])
    )

    # 3. Correlate with deployments and errors across dependencies
    deps = {"checkout-service": ["payment-gateway", "postgres-primary"]}
    evidence = correlator.correlate(
        primary_service=service_id,
        anomaly_time=anomaly_time,
        service_dependencies=deps,
    )
    evidence.anomalies = anomalies

    # 4. Retrieve similar past incidents
    symptom_tokens = [metric_name]
    for e in evidence.error_logs[:5]:
        symptom_tokens.extend(e["message"].split())
    scored_incidents = retriever.search_similar(
        affected_services=evidence.affected_services,
        symptom_tokens=symptom_tokens[:20],
        top_k=2,
    )
    matched_incidents = [item[0] for item in scored_incidents]

    # 5. Formulate evidence-backed investigation
    inv_id = f"INV-{uuid.uuid4().hex[:8]}"
    report = investigator.generate_investigation(
        investigation_id=inv_id,
        evidence=evidence,
        similar_incidents=matched_incidents,
    )
    return report


class VisualizeRequest(BaseModel):
    service_id: str = "checkout-service"
    metric_name: str = "error_rate_pct"
    z_threshold: float = 3.0
    min_baseline_samples: int = 8
    baseline_window_size: int = 20
    lookback_minutes: int = 15
    lookahead_minutes: int = 5
    use_simulator: bool = False
    metric_values: Optional[List[float]] = None
    logs: Optional[List[Dict[str, Any]]] = None
    deployments: Optional[List[Dict[str, Any]]] = None
    service_dependencies: Dict[str, List[str]] = Field(
        default_factory=lambda: {"checkout-service": ["payment-gateway", "postgres-primary"]}
    )


@app.post("/api/v1/visualize/run")
def visualize_run(req: VisualizeRequest) -> Dict[str, Any]:
    sandbox = StorageEngine(":memory:")
    now = datetime.now(timezone.utc)

    with trace_execution() as tracer:
        with tracer.span("pipeline.setup_and_ingest", {"use_simulator": req.use_simulator, "service_id": req.service_id}):
            if req.use_simulator:
                sim_logs, sim_metrics, sim_deploys, sim_inc = generate_scenario(base_time=now, service_name=req.service_id)
                sandbox.insert_logs(sim_logs)
                sandbox.insert_metrics(sim_metrics)
                sandbox.insert_deployments(sim_deploys)
                sandbox.insert_past_incidents(sim_inc)
            else:
                if req.metric_values is not None:
                    n = len(req.metric_values)
                    m_events = [
                        MetricEvent(
                            id=f"MET-{i}",
                            timestamp=now - timedelta(minutes=n - i),
                            service_id=req.service_id,
                            metric_name=req.metric_name,
                            value=float(v),
                            unit="unit",
                        )
                        for i, v in enumerate(req.metric_values)
                    ]
                    if m_events:
                        sandbox.insert_metrics(m_events)

                if req.logs:
                    l_events = [
                        LogEvent(
                            id=f"LOG-{i}",
                            timestamp=now - timedelta(minutes=int(item.get("minutes_ago", 2))),
                            service_id=item.get("service_id", req.service_id),
                            severity=Severity(item.get("severity", "ERROR")),
                            message=item.get("message", "Error event"),
                            trace_id=item.get("trace_id"),
                        )
                        for i, item in enumerate(req.logs)
                    ]
                    sandbox.insert_logs(l_events)

                if req.deployments:
                    d_events = [
                        DeploymentEvent(
                            id=f"DEP-{i}",
                            timestamp=now - timedelta(minutes=int(item.get("minutes_ago", 10))),
                            service_id=item.get("service_id", req.service_id),
                            release_version=item.get("release_version", "v2.5.0"),
                        )
                        for i, item in enumerate(req.deployments)
                    ]
                    sandbox.insert_deployments(d_events)

                _, _, _, past_inc = generate_scenario(base_time=now, service_name=req.service_id)
                sandbox.insert_past_incidents(past_inc)

        db_before = sandbox.get_schema_and_counts()

        v_detector = AnomalyDetector(z_threshold=req.z_threshold, min_baseline_samples=req.min_baseline_samples)
        v_correlator = IncidentCorrelator(sandbox)
        v_retriever = IncidentRetrievalEngine(sandbox)
        v_investigator = InvestigationEngine()

        series = sandbox.query_metric_series(service_id=req.service_id, metric_name=req.metric_name)
        if not series:
            tracer.record_branch("series_empty_404", "not series", True, {"service_id": req.service_id, "metric_name": req.metric_name})
            db_after = sandbox.get_schema_and_counts()
            sandbox.close()
            return {
                "error": f"No metric series found for {req.service_id}:{req.metric_name}",
                "status_code": 404,
                "report": None,
                "trace": tracer.events,
                "sql_queries": tracer.sql_queries,
                "db_state": db_after,
            }

        anomalies = v_detector.detect_in_series(
            service_id=req.service_id,
            metric_name=req.metric_name,
            data_points=series,
            baseline_window_size=req.baseline_window_size,
        )

        anomaly_time = anomalies[-1].timestamp if anomalies else datetime.fromisoformat(series[-1]["timestamp"])
        evidence = v_correlator.correlate(
            primary_service=req.service_id,
            anomaly_time=anomaly_time,
            lookback_minutes=req.lookback_minutes,
            lookahead_minutes=req.lookahead_minutes,
            service_dependencies=req.service_dependencies,
        )
        evidence.anomalies = anomalies

        symptom_tokens = [req.metric_name]
        for e in evidence.error_logs[:5]:
            symptom_tokens.extend(e["message"].split())

        scored_incidents = v_retriever.search_similar(
            affected_services=evidence.affected_services,
            symptom_tokens=symptom_tokens[:20],
            top_k=2,
        )
        report = v_investigator.generate_investigation(
            investigation_id=f"VIS-{uuid.uuid4().hex[:6]}",
            evidence=evidence,
            similar_incidents=[item[0] for item in scored_incidents],
        )

        db_after = sandbox.get_schema_and_counts()
        sandbox.close()

    return {
        "error": None,
        "status_code": 200,
        "report": report.model_dump(mode="json"),
        "trace": tracer.events,
        "sql_queries": tracer.sql_queries,
        "db_state": db_after,
    }


@app.get("/visualizer", response_class=HTMLResponse)
def visualizer_page() -> str:
    html_path = Path(__file__).parent / "visualizer.html"
    return html_path.read_text(encoding="utf-8")


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    html = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>faultline | Evidence-Driven Incident Investigation</title>
        <style>
            :root {
                --bg: #0f172a;
                --surface: #1e293b;
                --surface-hover: #334155;
                --border: #475569;
                --text-main: #f8fafc;
                --text-muted: #94a3b8;
                --accent: #38bdf8;
                --danger: #f87171;
                --warn: #fbbf24;
                --success: #34d399;
            }
            body {
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
                background-color: var(--bg);
                color: var(--text-main);
                margin: 0;
                padding: 24px;
            }
            header {
                display: flex;
                align-items: center;
                justify-content: space-between;
                border-bottom: 1px solid var(--border);
                padding-bottom: 16px;
                margin-bottom: 24px;
            }
            h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
            .badge {
                font-size: 0.75rem;
                padding: 4px 8px;
                border-radius: 4px;
                background: #0284c7;
                color: white;
                text-transform: uppercase;
                font-weight: 600;
            }
            .grid {
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 24px;
            }
            .card {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 8px;
                padding: 20px;
            }
            .card h2 {
                margin-top: 0;
                font-size: 1.1rem;
                display: flex;
                align-items: center;
                justify-content: space-between;
            }
            button {
                background: var(--accent);
                color: #0f172a;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
                font-weight: 600;
                cursor: pointer;
            }
            button:hover { opacity: 0.9; }
            .fact-item {
                border-left: 3px solid var(--accent);
                background: rgba(56, 189, 248, 0.05);
                padding: 8px 12px;
                margin-bottom: 8px;
                font-size: 0.9rem;
            }
            .hyp-item {
                border-left: 3px solid var(--warn);
                background: rgba(251, 191, 36, 0.05);
                padding: 12px;
                margin-bottom: 12px;
                border-radius: 0 4px 4px 0;
            }
            .evidence-tag {
                display: inline-block;
                background: var(--surface-hover);
                color: var(--accent);
                font-size: 0.75rem;
                padding: 2px 6px;
                border-radius: 3px;
                margin-right: 4px;
            }
            pre {
                background: #090d16;
                padding: 12px;
                border-radius: 4px;
                font-size: 0.85rem;
                overflow-x: auto;
            }
        </style>
    </head>
    <body>
        <header>
            <div>
                <h1>faultline <span class="badge">Evidence Engine</span></h1>
                <p style="margin: 4px 0 0; color: var(--text-muted); font-size: 0.9rem;">
                    Correlated telemetry, statistical anomaly detection, and citation-grounded incident analysis.
                </p>
            </div>
            <div>
                <button onclick="runSimulation()">Seed Synthetic Incident</button>
                <button onclick="fetchInvestigation()" style="margin-left: 8px; background: var(--success); color: #064e3b;">Run Investigation</button>
            </div>
        </header>

        <div class="grid">
            <div class="card">
                <h2>Observed Facts (Deterministic Telemetry)</h2>
                <div id="factsList"><p style="color: var(--text-muted);">No active investigation loaded. Click 'Seed Synthetic Incident' followed by 'Run Investigation'.</p></div>
            </div>

            <div class="card">
                <h2>Investigation Hypotheses & Diagnostic Plan</h2>
                <div id="hypothesesList"><p style="color: var(--text-muted);">Awaiting telemetry evidence...</p></div>
            </div>
        </div>

        <script>
            async function runSimulation() {
                const res = await fetch('/api/v1/simulate', { method: 'POST' });
                const data = await res.json();
                alert(`Simulated scenario loaded: ${data.logs} logs, ${data.metrics} metrics, ${data.deployments} deploy`);
            }

            async function fetchInvestigation() {
                const res = await fetch('/api/v1/investigate?service_id=checkout-service&metric_name=error_rate_pct');
                if (!res.ok) {
                    alert('Investigation failed. Ensure synthetic incident data is loaded first.');
                    return;
                }
                const data = await res.json();
                
                // Render Facts
                const factsContainer = document.getElementById('factsList');
                factsContainer.innerHTML = '';
                data.observed_facts.forEach(f => {
                    const div = document.createElement('div');
                    div.className = 'fact-item';
                    div.innerHTML = `<strong>${f.fact_id}</strong> [${f.source_type}]: ${f.description}`;
                    factsContainer.appendChild(div);
                });

                // Render Hypotheses & Steps
                const hypContainer = document.getElementById('hypothesesList');
                hypContainer.innerHTML = '';

                data.hypotheses.forEach(h => {
                    const div = document.createElement('div');
                    div.className = 'hyp-item';
                    const citations = h.supporting_evidence_ids.map(id => `<span class="evidence-tag">${id}</span>`).join(' ');
                    div.innerHTML = `
                        <div style="font-weight: 600; color: var(--warn); margin-bottom: 4px;">${h.hypothesis_id}: ${h.title} (Confidence: ${(h.confidence * 100).toFixed(0)}%)</div>
                        <div style="font-size: 0.9rem; margin-bottom: 6px;">${h.inferred_explanation}</div>
                        <div><strong style="font-size: 0.8rem; color: var(--text-muted);">Citations:</strong> ${citations}</div>
                        ${h.contraindications_or_caveats ? `<div style="font-size: 0.8rem; color: var(--text-muted); margin-top: 4px;"><em>Caveat: ${h.contraindications_or_caveats}</em></div>` : ''}
                    `;
                    hypContainer.appendChild(div);
                });

                if (data.suggested_diagnostic_steps.length > 0) {
                    const stepsHeader = document.createElement('h3');
                    stepsHeader.innerText = 'Prescribed Diagnostics';
                    stepsHeader.style.fontSize = '1rem';
                    stepsHeader.style.marginTop = '16px';
                    hypContainer.appendChild(stepsHeader);

                    data.suggested_diagnostic_steps.forEach(s => {
                        const sDiv = document.createElement('div');
                        sDiv.style.marginBottom = '8px';
                        sDiv.style.fontSize = '0.85rem';
                        sDiv.innerHTML = `<strong>Step ${s.step_number}:</strong> ${s.action} <code>${s.command_or_query || ''}</code>`;
                        hypContainer.appendChild(sDiv);
                    });
                }
            }
        </script>
    </body>
    </html>
    """
    return html
