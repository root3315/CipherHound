"""
CipherHound - Cryptographic Analysis and Detection Tool

A professional Python tool for security researchers to identify
encryption schemes, hash types, encodings, and perform cryptanalysis.
"""

__version__ = "1.0.0"
__author__ = "CipherHound Team"
__all__ = [
    "detect",
    "analyze",
    "CipherDetector",
    "HashIdentifier",
    "EncodingDetector",
    "AnalysisResult",
]

from .core.engine import DetectionEngine
from .core.result import AnalysisResult
from .detectors.cipher import CipherDetector
from .detectors.hash import HashIdentifier
from .detectors.encoding import EncodingDetector


def detect(data: str | bytes, **kwargs) -> list[AnalysisResult]:
    """
    Detect cryptographic patterns in the given data.
    
    Args:
        data: String or bytes to analyze
        **kwargs: Additional options (detector_types, min_confidence, etc.)
    
    Returns:
        List of AnalysisResult objects with detection findings
    """
    engine = DetectionEngine(**kwargs)
    return engine.detect(data)


def analyze(data: str | bytes, detailed: bool = False) -> dict:
    """
    Perform comprehensive analysis on the given data.
    
    Args:
        data: String or bytes to analyze
        detailed: If True, include detailed statistical analysis
    
    Returns:
        Dictionary containing all detection results and metadata
    """
    engine = DetectionEngine()
    return engine.analyze(data, detailed=detailed)
