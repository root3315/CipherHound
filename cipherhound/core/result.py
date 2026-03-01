"""Result classes for analysis output."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from .base import DetectionMatch, DetectionConfidence


@dataclass
class AnalysisResult:
    """Container for a single analysis result."""
    
    detector_type: str
    detector_name: str
    match: DetectionMatch
    timestamp: datetime = field(default_factory=datetime.now)
    context: dict[str, Any] = field(default_factory=dict)
    
    @property
    def confidence(self) -> DetectionConfidence:
        """Get confidence level of the match."""
        return self.match.confidence
    
    @property
    def pattern_name(self) -> str:
        """Get the name of the detected pattern."""
        return self.match.pattern_name
    
    def to_dict(self) -> dict:
        """Convert to dictionary representation."""
        return {
            "detector_type": self.detector_type,
            "detector_name": self.detector_name,
            "timestamp": self.timestamp.isoformat(),
            "match": self.match.to_dict(),
            "context": self.context,
        }
    
    def __str__(self) -> str:
        """String representation for CLI output."""
        confidence_emoji = {
            DetectionConfidence.CERTAIN: "✓✓",
            DetectionConfidence.VERY_HIGH: "✓+",
            DetectionConfidence.HIGH: "✓",
            DetectionConfidence.MEDIUM: "~",
            DetectionConfidence.LOW: "?",
            DetectionConfidence.VERY_LOW: "??",
        }
        emoji = confidence_emoji.get(self.confidence, "?")
        return (
            f"[{emoji}] {self.detector_type}: {self.pattern_name}\n"
            f"    Confidence: {self.confidence.name} ({self.confidence.score:.0%})\n"
            f"    Match: {self.match.matched_text[:50]}..."
            if len(self.match.matched_text) > 50
            else f"    Match: {self.match.matched_text}"
        )


@dataclass
class AnalysisReport:
    """Complete analysis report with all results."""
    
    input_hash: str
    input_length: int
    results: list[AnalysisResult] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    generated_at: datetime = field(default_factory=datetime.now)
    
    @property
    def summary(self) -> dict[str, int]:
        """Get count of results by detector type."""
        summary: dict[str, int] = {}
        for result in self.results:
            key = result.detector_type
            summary[key] = summary.get(key, 0) + 1
        return summary
    
    @property
    def high_confidence_results(self) -> list[AnalysisResult]:
        """Get only high confidence results."""
        return [
            r for r in self.results
            if r.confidence.value >= DetectionConfidence.HIGH.value
        ]
    
    def to_dict(self) -> dict:
        """Convert to dictionary representation."""
        return {
            "input_hash": self.input_hash,
            "input_length": self.input_length,
            "generated_at": self.generated_at.isoformat(),
            "summary": self.summary,
            "results": [r.to_dict() for r in self.results],
            "metadata": self.metadata,
        }
    
    def to_json(self, indent: int = 2) -> str:
        """Convert to JSON string."""
        import json
        return json.dumps(self.to_dict(), indent=indent, default=str)
