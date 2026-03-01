"""Main detection engine orchestrating all detectors."""

import hashlib
from dataclasses import dataclass, field
from typing import Any
from .base import BaseDetector, DetectionConfidence
from .result import AnalysisResult, AnalysisReport


@dataclass
class EngineConfig:
    """Configuration for the detection engine."""
    
    min_confidence: DetectionConfidence = DetectionConfidence.LOW
    enabled_detectors: list[str] | None = None
    max_results: int = 100
    include_context: bool = True
    context_window: int = 50


class DetectionEngine:
    """
    Main engine that orchestrates all detector modules.
    
    Supports plugin architecture for adding new detectors.
    """
    
    def __init__(self, **config_kwargs: Any):
        """
        Initialize the detection engine.
        
        Args:
            **config_kwargs: Configuration options for EngineConfig
        """
        self.config = EngineConfig(**config_kwargs)
        self._detectors: dict[str, BaseDetector] = {}
        self._detector_order: list[str] = []
        self._register_builtin_detectors()
    
    def _register_builtin_detectors(self) -> None:
        """Register all built-in detector modules."""
        from ..detectors.cipher import CipherDetector
        from ..detectors.hash import HashIdentifier
        from ..detectors.encoding import EncodingDetector
        
        detectors = [
            CipherDetector(self.config.min_confidence),
            HashIdentifier(self.config.min_confidence),
            EncodingDetector(self.config.min_confidence),
        ]
        
        for detector in detectors:
            self.register_detector(detector)
    
    def register_detector(self, detector: BaseDetector) -> None:
        """
        Register a detector plugin.
        
        Args:
            detector: Detector instance to register
        """
        self._detectors[detector.name] = detector
        if detector.name not in self._detector_order:
            self._detector_order.append(detector.name)
    
    def unregister_detector(self, name: str) -> bool:
        """
        Unregister a detector by name.
        
        Args:
            name: Name of detector to unregister
        
        Returns:
            True if detector was unregistered, False if not found
        """
        if name in self._detectors:
            del self._detectors[name]
            self._detector_order.remove(name)
            return True
        return False
    
    def list_detectors(self) -> list[dict[str, str]]:
        """
        List all registered detectors.
        
        Returns:
            List of dicts with detector name and description
        """
        return [
            {"name": name, "description": self._detectors[name].description}
            for name in self._detector_order
            if name in self._detectors
        ]
    
    def detect(self, data: str | bytes) -> list[AnalysisResult]:
        """
        Run all detectors on the input data.
        
        Args:
            data: String or bytes to analyze
        
        Returns:
            List of AnalysisResult objects
        """
        results: list[AnalysisResult] = []
        
        for detector_name in self._detector_order:
            if (
                self.config.enabled_detectors
                and detector_name not in self.config.enabled_detectors
            ):
                continue
            
            detector = self._detectors.get(detector_name)
            if not detector:
                continue
            
            matches = detector.detect(data)
            
            for match in matches[: self.config.max_results]:
                context = {}
                if self.config.include_context and isinstance(data, str):
                    start = max(0, match.start_pos - self.config.context_window)
                    end = min(len(data), match.end_pos + self.config.context_window)
                    context["surrounding_text"] = data[start:end]
                
                result = AnalysisResult(
                    detector_type=detector.name,
                    detector_name=detector_name,
                    match=match,
                    context=context,
                )
                results.append(result)
        
        return results
    
    def analyze(self, data: str | bytes, detailed: bool = False) -> dict:
        """
        Perform comprehensive analysis.
        
        Args:
            data: String or bytes to analyze
            detailed: Include detailed statistics if True
        
        Returns:
            Dictionary with complete analysis results
        """
        input_str = (
            data.decode("utf-8", errors="replace")
            if isinstance(data, bytes)
            else data
        )
        input_hash = hashlib.sha256(input_str.encode()).hexdigest()[:16]
        
        results = self.detect(data)
        
        report = AnalysisReport(
            input_hash=input_hash,
            input_length=len(input_str),
            results=results,
            metadata={
                "detailed": detailed,
                "detector_count": len(self._detectors),
            },
        )
        
        if detailed:
            report.metadata["detector_stats"] = {
                name: detector.get_stats()
                for name, detector in self._detectors.items()
            }
        
        return report.to_dict()
    
    def __enter__(self) -> "DetectionEngine":
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit - reset all detector stats."""
        for detector in self._detectors.values():
            detector.reset_stats()
