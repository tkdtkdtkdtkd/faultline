from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class LogEvent(BaseModel):
    id: str
    timestamp: datetime
    service_id: str
    severity: Severity = Severity.INFO
    message: str
    trace_id: Optional[str] = None
    release_version: Optional[str] = None
    attributes: Dict[str, Any] = Field(default_factory=dict)


class MetricEvent(BaseModel):
    id: str
    timestamp: datetime
    service_id: str
    metric_name: str
    value: float
    unit: Optional[str] = None
    release_version: Optional[str] = None
    attributes: Dict[str, Any] = Field(default_factory=dict)


class DeploymentEvent(BaseModel):
    id: str
    timestamp: datetime
    service_id: str
    release_version: str
    environment: str = "production"
    git_commit: Optional[str] = None
    deployed_by: Optional[str] = None
    attributes: Dict[str, Any] = Field(default_factory=dict)


class IncidentRecord(BaseModel):
    id: str
    title: str
    summary: str
    affected_services: List[str]
    root_cause_summary: str
    resolution_steps: List[str]
    symptom_tags: List[str]
    created_at: datetime
