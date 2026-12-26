"""Structured scan report models."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class ScanResult:
    """Result of one TCP connection check."""

    host: str
    port: int
    state: str
    latency_ms: float | None = None
    error: str | None = None


@dataclass
class ScanReport:
    """A complete bounded TCP scan report."""

    target: str
    hosts: list[str]
    ports: list[int]
    results: list[ScanResult] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool: str = "CyberSentinel NetScope"
    version: str = "0.1.0"

    @property
    def open_count(self) -> int:
        """Return the number of open TCP endpoints."""
        return sum(result.state == "open" for result in self.results)

    def to_dict(self) -> dict:
        """Convert the report to JSON-compatible data."""
        return asdict(self)
