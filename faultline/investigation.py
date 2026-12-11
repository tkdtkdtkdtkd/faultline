from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from faultline.correlator import CorrelatedEvidence
from faultline.models import IncidentRecord
from faultline.tracer import get_tracer


class EvidenceFact(BaseModel):
    fact_id: str
    source_type: str  # "metric_anomaly", "deployment", "error_log"
    source_id: str
    description: str
    timestamp: datetime


class InvestigationHypothesis(BaseModel):
    hypothesis_id: str
    title: str
    inferred_explanation: str
    confidence: float
    supporting_evidence_ids: List[str]
    contraindications_or_caveats: Optional[str] = None


class DiagnosticStep(BaseModel):
    step_number: int
    action: str
    command_or_query: Optional[str] = None
    target_service_or_resource: str


class InvestigationReport(BaseModel):
    investigation_id: str
    created_at: datetime
    primary_service: str
    is_synthesized_by_llm: bool
    observed_facts: List[EvidenceFact]
    hypotheses: List[InvestigationHypothesis]
    suggested_diagnostic_steps: List[DiagnosticStep]
    similar_past_incidents: List[Dict[str, Any]]
    citation_coverage: float  # Percentage of supporting_evidence_ids strictly grounded in facts


class InvestigationEngine:
    def __init__(self, api_key: Optional[str] = None, model_name: str = "gemini-1.5-pro"):
        self.api_key = api_key
        self.model_name = model_name

    def build_deterministic_facts(
        self,
        evidence: CorrelatedEvidence,
    ) -> List[EvidenceFact]:
        facts: List[EvidenceFact] = []
        fact_idx = 1

        for a in evidence.anomalies:
            facts.append(
                EvidenceFact(
                    fact_id=f"FACT-{fact_idx}",
                    source_type="metric_anomaly",
                    source_id=f"{a.service_id}:{a.metric_name}",
                    description=f"Observed {a.direction} in {a.metric_name} ({a.observed_value:.2f}) on {a.service_id}. Baseline mean: {a.baseline_mean:.2f}, z-score: {a.z_score:.2f}.",
                    timestamp=a.timestamp,
                )
            )
            fact_idx += 1

        for d in evidence.correlated_deployments:
            facts.append(
                EvidenceFact(
                    fact_id=f"FACT-{fact_idx}",
                    source_type="deployment",
                    source_id=d["id"],
                    description=f"Deployment of {d['service_id']} to {d['release_version']} (env: {d['environment']}) by {d.get('deployed_by', 'system')}.",
                    timestamp=datetime.fromisoformat(d["timestamp"]),
                )
            )
            fact_idx += 1

        for log in evidence.error_logs[:15]:
            facts.append(
                EvidenceFact(
                    fact_id=f"FACT-{fact_idx}",
                    source_type="error_log",
                    source_id=log["id"],
                    description=f"[{log['severity']}] on {log['service_id']}: {log['message'][:160]}",
                    timestamp=datetime.fromisoformat(log["timestamp"]),
                )
            )
            fact_idx += 1

        return facts

    def generate_investigation(
        self,
        investigation_id: str,
        evidence: CorrelatedEvidence,
        similar_incidents: List[IncidentRecord],
    ) -> InvestigationReport:
        tracer = get_tracer()
        if tracer:
            with tracer.span(
                "InvestigationEngine.generate_investigation",
                {"investigation_id": investigation_id, "primary_service": evidence.primary_service},
            ):
                return self._generate_impl(investigation_id, evidence, similar_incidents, tracer)
        return self._generate_impl(investigation_id, evidence, similar_incidents, None)

    def _generate_impl(
        self,
        investigation_id: str,
        evidence: CorrelatedEvidence,
        similar_incidents: List[IncidentRecord],
        tracer: Any,
    ) -> InvestigationReport:
        facts = self.build_deterministic_facts(evidence)
        valid_fact_ids = {f.fact_id for f in facts}

        # Deterministic analysis mode (runs even if no LLM key is configured)
        hypotheses: List[InvestigationHypothesis] = []
        diagnostic_steps: List[DiagnosticStep] = []

        deploys = [f for f in facts if f.source_type == "deployment"]
        anomalies = [f for f in facts if f.source_type == "metric_anomaly"]
        errors = [f for f in facts if f.source_type == "error_log"]

        has_deploy_correlation = bool(deploys and (anomalies or errors))
        if tracer:
            tracer.record_branch(
                "hypothesis_selection",
                "deploys and (anomalies or errors)",
                has_deploy_correlation,
                {"deploys": len(deploys), "anomalies": len(anomalies), "errors": len(errors)},
            )

        if has_deploy_correlation:
            supporting = [deploys[0].fact_id]
            if anomalies:
                supporting.append(anomalies[0].fact_id)
            if errors:
                supporting.append(errors[0].fact_id)

            hypotheses.append(
                InvestigationHypothesis(
                    hypothesis_id="HYP-1",
                    title="Regression or misconfiguration introduced during recent deployment",
                    inferred_explanation=f"A deployment ({deploys[0].description}) immediately preceded anomalous metric activity or elevated error spikes.",
                    confidence=0.82 if len(errors) > 2 else 0.65,
                    supporting_evidence_ids=supporting,
                    contraindications_or_caveats="Correlation does not guarantee causation; check if traffic or external upstream failures coincided.",
                )
            )
            diagnostic_steps.append(
                DiagnosticStep(
                    step_number=1,
                    action="Inspect git commit diff and configuration changes in the recent deployment",
                    command_or_query=f"git log -n 5 --stat",
                    target_service_or_resource=evidence.primary_service,
                )
            )
            diagnostic_steps.append(
                DiagnosticStep(
                    step_number=2,
                    action="Assess rollback feasibility or canary degradation",
                    command_or_query="kubectl rollout status deployment/" + evidence.primary_service,
                    target_service_or_resource=evidence.primary_service,
                )
            )
        elif errors:
            supporting = [e.fact_id for e in errors[:3]]
            hypotheses.append(
                InvestigationHypothesis(
                    hypothesis_id="HYP-1",
                    title="Service error rate threshold breach under runtime conditions",
                    inferred_explanation="Elevated error logs observed without a direct deployment record in the immediate window.",
                    confidence=0.60,
                    supporting_evidence_ids=supporting,
                    contraindications_or_caveats="Check downstream infrastructure dependencies or rate limits.",
                )
            )
            diagnostic_steps.append(
                DiagnosticStep(
                    step_number=1,
                    action="Query error trace stacks across active traces",
                    command_or_query=f"grep -i 'exception' /var/log/{evidence.primary_service}.log",
                    target_service_or_resource=evidence.primary_service,
                )
            )

        # Calculate evidence citation coverage
        total_citations = 0
        valid_citations = 0
        for hyp in hypotheses:
            for eid in hyp.supporting_evidence_ids:
                total_citations += 1
                if eid in valid_fact_ids:
                    valid_citations += 1

        coverage = (valid_citations / total_citations) if total_citations > 0 else 1.0

        past_inc_summary = [
            {
                "id": inc.id,
                "title": inc.title,
                "root_cause_summary": inc.root_cause_summary,
                "resolution_steps": inc.resolution_steps,
            }
            for inc in similar_incidents
        ]

        return InvestigationReport(
            investigation_id=investigation_id,
            created_at=datetime.utcnow(),
            primary_service=evidence.primary_service,
            is_synthesized_by_llm=False,
            observed_facts=facts,
            hypotheses=hypotheses,
            suggested_diagnostic_steps=diagnostic_steps,
            similar_past_incidents=past_inc_summary,
            citation_coverage=round(coverage, 3),
        )
