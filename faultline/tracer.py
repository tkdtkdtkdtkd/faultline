import contextlib
import contextvars
import time
from typing import Any, Dict, Iterator, List, Optional

_current_tracer: contextvars.ContextVar[Optional["ExecutionTracer"]] = contextvars.ContextVar(
    "faultline_tracer", default=None
)


def get_tracer() -> Optional["ExecutionTracer"]:
    return _current_tracer.get()


def _describe_value(val: Any) -> Dict[str, Any]:
    t = type(val).__name__
    size: Optional[int] = None
    if isinstance(val, (list, tuple, dict, set, str, bytes)):
        size = len(val)
    elif hasattr(val, "shape"):
        size = int(val.shape[0]) if len(val.shape) > 0 else 0

    if isinstance(val, float):
        preview: Any = round(val, 6)
    elif isinstance(val, (int, bool, type(None))):
        preview = val
    elif isinstance(val, str):
        preview = val if len(val) <= 120 else val[:117] + "..."
    elif isinstance(val, list):
        preview = f"[{len(val)} items]" if len(val) > 5 else [_describe_value(x)["preview"] for x in val]
    elif isinstance(val, dict):
        preview = {str(k): _describe_value(v)["preview"] for k, v in list(val.items())[:8]}
    else:
        s = str(val)
        preview = s if len(s) <= 120 else s[:117] + "..."

    return {"type": t, "size": size, "preview": preview}


class ExecutionTracer:
    def __init__(self) -> None:
        self._t0_ns = time.perf_counter_ns()
        self.events: List[Dict[str, Any]] = []
        self.sql_queries: List[Dict[str, Any]] = []
        self._depth = 0
        self._last_vars: Dict[str, Any] = {}

    def _now_us(self) -> float:
        return round((time.perf_counter_ns() - self._t0_ns) / 1000.0, 2)

    def _compute_diff(self, snapshot: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        diffs: Dict[str, Dict[str, Any]] = {}
        for k, v in snapshot.items():
            prev = self._last_vars.get(k)
            if prev is None:
                diffs[k] = {"status": "added", "after": v["preview"]}
            elif prev["preview"] != v["preview"] or prev["type"] != v["type"]:
                diffs[k] = {"status": "changed", "before": prev["preview"], "after": v["preview"]}
        self._last_vars.update(snapshot)
        return diffs

    @contextlib.contextmanager
    def span(self, name: str, variables: Optional[Dict[str, Any]] = None) -> Iterator[None]:
        start_us = self._now_us()
        depth = self._depth
        self._depth += 1
        snap = {k: _describe_value(v) for k, v in (variables or {}).items()}
        diff = self._compute_diff(snap)
        idx = len(self.events)
        self.events.append(
            {
                "seq": idx,
                "kind": "call",
                "name": name,
                "depth": depth,
                "start_us": start_us,
                "end_us": start_us,
                "duration_us": 0.0,
                "variables": snap,
                "diff": diff,
            }
        )
        try:
            yield
        finally:
            end_us = self._now_us()
            self._depth -= 1
            self.events[idx]["end_us"] = end_us
            self.events[idx]["duration_us"] = round(end_us - start_us, 2)

    def record_branch(self, name: str, condition: str, taken: bool, variables: Optional[Dict[str, Any]] = None) -> None:
        now = self._now_us()
        snap = {k: _describe_value(v) for k, v in (variables or {}).items()}
        diff = self._compute_diff(snap)
        self.events.append(
            {
                "seq": len(self.events),
                "kind": "branch",
                "name": name,
                "depth": self._depth,
                "start_us": now,
                "end_us": now,
                "duration_us": 0.0,
                "condition": condition,
                "taken": taken,
                "variables": snap,
                "diff": diff,
            }
        )

    def record_loop_iter(self, name: str, index: int, variables: Optional[Dict[str, Any]] = None) -> None:
        now = self._now_us()
        snap = {k: _describe_value(v) for k, v in (variables or {}).items()}
        diff = self._compute_diff(snap)
        self.events.append(
            {
                "seq": len(self.events),
                "kind": "loop_iter",
                "name": f"{name}[{index}]",
                "depth": self._depth,
                "start_us": now,
                "end_us": now,
                "duration_us": 0.0,
                "variables": snap,
                "diff": diff,
            }
        )

    def record_sql(
        self,
        table: str,
        operation: str,
        query: str,
        row_count: int,
        duration_us: float,
        params_count: int = 0,
    ) -> None:
        end_us = self._now_us()
        start_us = round(max(0.0, end_us - duration_us), 2)
        entry = {
            "seq": len(self.events),
            "kind": "sql",
            "name": f"SQL {operation} {table}",
            "depth": self._depth,
            "start_us": start_us,
            "end_us": end_us,
            "duration_us": round(duration_us, 2),
            "table": table,
            "operation": operation,
            "query": " ".join(query.split()),
            "row_count": row_count,
            "params_count": params_count,
            "variables": {
                "table": _describe_value(table),
                "row_count": _describe_value(row_count),
                "duration_us": _describe_value(round(duration_us, 2)),
            },
            "diff": {},
        }
        self.events.append(entry)
        self.sql_queries.append(entry)


@contextlib.contextmanager
def trace_execution() -> Iterator[ExecutionTracer]:
    tracer = ExecutionTracer()
    token = _current_tracer.set(tracer)
    try:
        yield tracer
    finally:
        _current_tracer.reset(token)
