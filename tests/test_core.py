"""Tests for core engine and base classes."""

import pytest
from cipherhound.core.base import DetectionConfidence, DetectionMatch, BaseDetector
from cipherhound.core.engine import DetectionEngine, EngineConfig
from cipherhound.core.result import AnalysisResult, AnalysisReport


class TestDetectionConfidence:
    """Tests for DetectionConfidence enum."""
    
    def test_confidence_scores(self):
        """Test confidence score values."""
        assert DetectionConfidence.VERY_LOW.score == 0.1
        assert DetectionConfidence.LOW.score == 0.3
        assert DetectionConfidence.MEDIUM.score == 0.5
        assert DetectionConfidence.HIGH.score == 0.7
        assert DetectionConfidence.VERY_HIGH.score == 0.9
        assert DetectionConfidence.CERTAIN.score == 1.0
    
    def test_from_score(self):
        """Test creating confidence from score."""
        assert DetectionConfidence.from_score(1.0) == DetectionConfidence.CERTAIN
        assert DetectionConfidence.from_score(0.9) == DetectionConfidence.VERY_HIGH
        assert DetectionConfidence.from_score(0.7) == DetectionConfidence.HIGH
        assert DetectionConfidence.from_score(0.5) == DetectionConfidence.MEDIUM
        assert DetectionConfidence.from_score(0.3) == DetectionConfidence.LOW
        assert DetectionConfidence.from_score(0.1) == DetectionConfidence.VERY_LOW


class TestDetectionMatch:
    """Tests for DetectionMatch dataclass."""
    
    def test_create_match(self):
        """Test creating a DetectionMatch."""
        match = DetectionMatch(
            pattern_name="Test Pattern",
            confidence=DetectionConfidence.HIGH,
            matched_text="test123",
            start_pos=0,
            end_pos=7,
            metadata={"type": "test"},
        )
        
        assert match.pattern_name == "Test Pattern"
        assert match.confidence == DetectionConfidence.HIGH
        assert match.matched_text == "test123"
        assert match.start_pos == 0
        assert match.end_pos == 7
    
    def test_to_dict(self):
        """Test converting match to dictionary."""
        match = DetectionMatch(
            pattern_name="SHA-256",
            confidence=DetectionConfidence.VERY_HIGH,
            matched_text="abc123",
            start_pos=10,
            end_pos=16,
        )
        
        result = match.to_dict()
        assert result["pattern_name"] == "SHA-256"
        assert result["confidence"] == "VERY_HIGH"
        assert result["confidence_score"] == 0.9
        assert result["matched_text"] == "abc123"


class TestEngineConfig:
    """Tests for EngineConfig."""
    
    def test_default_config(self):
        """Test default configuration values."""
        config = EngineConfig()
        assert config.min_confidence == DetectionConfidence.LOW
        assert config.enabled_detectors is None
        assert config.max_results == 100
        assert config.include_context is True
    
    def test_custom_config(self):
        """Test custom configuration."""
        config = EngineConfig(
            min_confidence=DetectionConfidence.HIGH,
            max_results=50,
            include_context=False,
        )
        assert config.min_confidence == DetectionConfidence.HIGH
        assert config.max_results == 50
        assert config.include_context is False


class TestDetectionEngine:
    """Tests for DetectionEngine."""
    
    def test_engine_initialization(self):
        """Test engine initializes with default detectors."""
        engine = DetectionEngine()
        detectors = engine.list_detectors()
        
        assert len(detectors) >= 3
        detector_names = [d["name"] for d in detectors]
        assert "cipher" in detector_names
        assert "hash" in detector_names
        assert "encoding" in detector_names
    
    def test_engine_detect(self):
        """Test basic detection functionality."""
        engine = DetectionEngine()
        
        # Test hash detection
        results = engine.detect("5d41402abc4b2a76b9719d911017c592")
        assert len(results) > 0
        
        # Test Base64 detection
        results = engine.detect("SGVsbG8gV29ybGQh")
        assert len(results) > 0
    
    def test_engine_analyze(self):
        """Test comprehensive analysis."""
        engine = DetectionEngine()
        report = engine.analyze("5d41402abc4b2a76b9719d911017c592")
        
        assert "input_hash" in report
        assert "input_length" in report
        assert "results" in report
        assert "summary" in report
    
    def test_engine_context_manager(self):
        """Test engine as context manager."""
        with DetectionEngine() as engine:
            results = engine.detect("test")
            assert isinstance(results, list)
    
    def test_register_detector(self):
        """Test registering custom detector."""
        engine = DetectionEngine()
        initial_count = len(engine.list_detectors())
        
        class TestDetector(BaseDetector):
            name = "test"
            description = "Test detector"
            
            def detect(self, data):
                return []
        
        engine.register_detector(TestDetector())
        assert len(engine.list_detectors()) == initial_count + 1
    
    def test_unregister_detector(self):
        """Test unregistering detector."""
        engine = DetectionEngine()
        
        class TestDetector(BaseDetector):
            name = "test_unregister"
            description = "Test detector"
            
            def detect(self, data):
                return []
        
        detector = TestDetector()
        engine.register_detector(detector)
        assert engine.unregister_detector("test_unregister") is True
        assert engine.unregister_detector("nonexistent") is False


class TestAnalysisResult:
    """Tests for AnalysisResult."""
    
    def test_result_creation(self):
        """Test creating AnalysisResult."""
        match = DetectionMatch(
            pattern_name="MD5",
            confidence=DetectionConfidence.HIGH,
            matched_text="abc123",
            start_pos=0,
            end_pos=6,
        )
        
        result = AnalysisResult(
            detector_type="hash",
            detector_name="hash",
            match=match,
        )
        
        assert result.pattern_name == "MD5"
        assert result.confidence == DetectionConfidence.HIGH
    
    def test_result_to_dict(self):
        """Test converting result to dictionary."""
        match = DetectionMatch(
            pattern_name="Test",
            confidence=DetectionConfidence.MEDIUM,
            matched_text="test",
            start_pos=0,
            end_pos=4,
        )
        
        result = AnalysisResult(
            detector_type="test",
            detector_name="test",
            match=match,
        )
        
        d = result.to_dict()
        assert d["detector_type"] == "test"
        assert "timestamp" in d


class TestAnalysisReport:
    """Tests for AnalysisReport."""
    
    def test_report_creation(self):
        """Test creating AnalysisReport."""
        report = AnalysisReport(
            input_hash="abc123",
            input_length=100,
        )
        
        assert report.input_hash == "abc123"
        assert report.input_length == 100
        assert report.results == []
    
    def test_report_summary(self):
        """Test report summary calculation."""
        match = DetectionMatch(
            pattern_name="Test",
            confidence=DetectionConfidence.HIGH,
            matched_text="test",
            start_pos=0,
            end_pos=4,
        )
        
        result1 = AnalysisResult(
            detector_type="hash",
            detector_name="hash",
            match=match,
        )
        result2 = AnalysisResult(
            detector_type="hash",
            detector_name="hash",
            match=match,
        )
        result3 = AnalysisResult(
            detector_type="encoding",
            detector_name="encoding",
            match=match,
        )
        
        report = AnalysisReport(
            input_hash="abc",
            input_length=10,
            results=[result1, result2, result3],
        )
        
        summary = report.summary
        assert summary["hash"] == 2
        assert summary["encoding"] == 1
    
    def test_report_to_json(self):
        """Test converting report to JSON."""
        report = AnalysisReport(
            input_hash="abc123",
            input_length=50,
        )
        
        json_str = report.to_json()
        assert "abc123" in json_str
        assert "50" in json_str
