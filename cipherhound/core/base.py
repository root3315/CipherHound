"""Base classes and interfaces for detector modules."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any


class DetectionConfidence(Enum):
    """Confidence levels for detection results."""
    
    VERY_LOW = auto()
    LOW = auto()
    MEDIUM = auto()
    HIGH = auto()
    VERY_HIGH = auto()
    CERTAIN = auto()
    
    @property
    def score(self) -> float:
        """Return numeric score for confidence level."""
        scores = {
            DetectionConfidence.VERY_LOW: 0.1,
            DetectionConfidence.LOW: 0.3,
            DetectionConfidence.MEDIUM: 0.5,
            DetectionConfidence.HIGH: 0.7,
            DetectionConfidence.VERY_HIGH: 0.9,
            DetectionConfidence.CERTAIN: 1.0,
        }
        return scores[self]
    
    @classmethod
    def from_score(cls, score: float) -> "DetectionConfidence":
        """Create confidence level from numeric score."""
        if score >= 1.0:
            return cls.CERTAIN
        elif score >= 0.85:
            return cls.VERY_HIGH
        elif score >= 0.7:
            return cls.HIGH
        elif score >= 0.5:
            return cls.MEDIUM
        elif score >= 0.3:
            return cls.LOW
        else:
            return cls.VERY_LOW


@dataclass
class DetectionMatch:
    """Represents a single detection match."""
    
    pattern_name: str
    confidence: DetectionConfidence
    matched_text: str
    start_pos: int
    end_pos: int
    metadata: dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        """Convert to dictionary representation."""
        return {
            "pattern_name": self.pattern_name,
            "confidence": self.confidence.name,
            "confidence_score": self.confidence.score,
            "matched_text": self.matched_text,
            "start_pos": self.start_pos,
            "end_pos": self.end_pos,
            "metadata": self.metadata,
        }


class BaseDetector(ABC):
    """Abstract base class for all detector types."""
    
    name: str = "base"
    description: str = "Base detector"
    
    def __init__(self, min_confidence: DetectionConfidence = DetectionConfidence.LOW):
        """
        Initialize detector with minimum confidence threshold.
        
        Args:
            min_confidence: Minimum confidence level for results
        """
        self.min_confidence = min_confidence
        self._stats: dict[str, Any] = {}
    
    @abstractmethod
    def detect(self, data: str | bytes) -> list[DetectionMatch]:
        """
        Detect patterns in the given data.
        
        Args:
            data: String or bytes to analyze
        
        Returns:
            List of DetectionMatch objects
        """
        pass
    
    def _normalize_input(self, data: str | bytes) -> str:
        """Convert bytes to string if necessary."""
        if isinstance(data, bytes):
            try:
                return data.decode("utf-8", errors="replace")
            except Exception:
                return data.decode("latin-1", errors="replace")
        return data
    
    def _filter_by_confidence(
        self, matches: list[DetectionMatch]
    ) -> list[DetectionMatch]:
        """Filter matches below minimum confidence threshold."""
        return [
            m for m in matches 
            if m.confidence.value >= self.min_confidence.value
        ]
    
    def get_stats(self) -> dict[str, Any]:
        """Return detection statistics."""
        return self._stats.copy()
    
    def reset_stats(self) -> None:
        """Reset detection statistics."""
        self._stats = {}
