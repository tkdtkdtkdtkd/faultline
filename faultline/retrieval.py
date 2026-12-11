import math
import re
from typing import Any, Dict, List, Set, Tuple
from faultline.models import IncidentRecord
from faultline.storage import StorageEngine
from faultline.tracer import get_tracer


def _tokenize(text: str) -> Set[str]:
    return set(re.findall(r"[a-zA-Z0-9_-]+", text.lower()))


class IncidentRetrievalEngine:
    def __init__(self, storage: StorageEngine):
        self.storage = storage

    def search_similar(
        self,
        affected_services: List[str],
        symptom_tokens: List[str],
        top_k: int = 3,
    ) -> List[Tuple[IncidentRecord, float]]:
        tracer = get_tracer()
        if tracer:
            with tracer.span(
                "IncidentRetrievalEngine.search_similar",
                {"affected_services": affected_services, "symptom_tokens": symptom_tokens, "top_k": top_k},
            ):
                return self._search_impl(affected_services, symptom_tokens, top_k, tracer)
        return self._search_impl(affected_services, symptom_tokens, top_k, None)

    def _search_impl(
        self,
        affected_services: List[str],
        symptom_tokens: List[str],
        top_k: int,
        tracer: Any,
    ) -> List[Tuple[IncidentRecord, float]]:
        incidents = self.storage.list_past_incidents()
        if not incidents:
            return []

        query_services = set(s.lower() for s in affected_services)
        query_terms = set(t.lower() for t in symptom_tokens)

        scored: List[Tuple[IncidentRecord, float]] = []

        for idx, inc in enumerate(incidents):
            inc_services = set(s.lower() for s in inc.affected_services)
            inc_tokens = _tokenize(f"{inc.title} {inc.summary} {inc.root_cause_summary} {' '.join(inc.symptom_tags)}")

            # Service overlap (weight 0.4)
            svc_intersection = query_services.intersection(inc_services)
            svc_union = query_services.union(inc_services)
            svc_score = (len(svc_intersection) / len(svc_union)) if svc_union else 0.0

            # Lexical symptom overlap (weight 0.6)
            token_intersection = query_terms.intersection(inc_tokens)
            token_score = (len(token_intersection) / len(query_terms)) if query_terms else 0.0

            total_score = (0.4 * svc_score) + (0.6 * token_score)
            if tracer:
                tracer.record_loop_iter(
                    "score_past_incident",
                    idx,
                    {
                        "incident_id": inc.id,
                        "svc_score": round(svc_score, 4),
                        "token_score": round(token_score, 4),
                        "total_score": round(total_score, 4),
                    },
                )
            if total_score > 0.0:
                scored.append((inc, round(total_score, 4)))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]
