from dataclasses import dataclass, field
from datetime import datetime
from typing import List


@dataclass(slots=True)
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    path: str
    status: int
    bytes_sent: int
    user_agent: str


@dataclass(slots=True)
class SecurityIncident:
    incident_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    source_ip: str
    description: str
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "type": self.incident_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "description": self.description,
            "evidence_count": len(self.evidence),
            "sample_logs": self.evidence[:3],
        }
