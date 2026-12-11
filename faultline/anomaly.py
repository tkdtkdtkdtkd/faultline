from datetime import datetime
from typing import Any, Dict, List, Optional
import numpy as np
from pydantic import BaseModel

from faultline.tracer import get_tracer


class MetricAnomaly(BaseModel):
    service_id: str
    metric_name: str
    timestamp: datetime
    observed_value: float
    baseline_mean: float
    baseline_std: float
    z_score: float
    is_anomaly: bool
    direction: str  # "spike" or "drop"


class AnomalyDetector:
    def __init__(self, z_threshold: float = 3.0, min_baseline_samples: int = 10):
        self.z_threshold = z_threshold
        self.min_baseline_samples = min_baseline_samples

    def detect_in_series(
        self,
        service_id: str,
        metric_name: str,
        data_points: List[Dict[str, Any]],
        baseline_window_size: int = 20,
    ) -> List[MetricAnomaly]:
        tracer = get_tracer()
        if tracer:
            with tracer.span(
                "AnomalyDetector.detect_in_series",
                {
                    "service_id": service_id,
                    "metric_name": metric_name,
                    "data_points_len": len(data_points),
                    "z_threshold": self.z_threshold,
                    "min_baseline_samples": self.min_baseline_samples,
                    "baseline_window_size": baseline_window_size,
                },
            ):
                return self._detect_impl(service_id, metric_name, data_points, baseline_window_size, tracer)
        return self._detect_impl(service_id, metric_name, data_points, baseline_window_size, None)

    def _detect_impl(
        self,
        service_id: str,
        metric_name: str,
        data_points: List[Dict[str, Any]],
        baseline_window_size: int,
        tracer: Any,
    ) -> List[MetricAnomaly]:
        if len(data_points) < self.min_baseline_samples:
            if tracer:
                tracer.record_branch(
                    "min_baseline_samples_guard",
                    f"len(data_points) ({len(data_points)}) < min_baseline_samples ({self.min_baseline_samples})",
                    True,
                    {"anomalies_found": 0},
                )
            return []

        values = np.array([pt["value"] for pt in data_points], dtype=float)
        anomalies: List[MetricAnomaly] = []

        for i in range(self.min_baseline_samples, len(data_points)):
            start_idx = max(0, i - baseline_window_size)
            window = values[start_idx:i]

            mean = float(np.mean(window))
            std = float(np.std(window))

            # Standard deviation floor prevents division by zero on flat baselines
            effective_std = std if std > 1e-6 else 1e-6
            val = float(values[i])
            z_score = float((val - mean) / effective_std)
            is_anom = abs(z_score) >= self.z_threshold

            if tracer:
                tracer.record_loop_iter(
                    "rolling_zscore",
                    i,
                    {
                        "index": i,
                        "window_range": f"[{start_idx}:{i}]",
                        "val": val,
                        "mean": round(mean, 4),
                        "std": round(std, 6),
                        "effective_std": round(effective_std, 6),
                        "z_score": round(z_score, 4),
                        "is_anomaly": is_anom,
                    },
                )

            if is_anom:
                direction = "spike" if z_score > 0 else "drop"
                ts = datetime.fromisoformat(data_points[i]["timestamp"])
                anomalies.append(
                    MetricAnomaly(
                        service_id=service_id,
                        metric_name=metric_name,
                        timestamp=ts,
                        observed_value=val,
                        baseline_mean=mean,
                        baseline_std=std,
                        z_score=z_score,
                        is_anomaly=True,
                        direction=direction,
                    )
                )

        return anomalies
