"""Tests for CLI interface."""

import pytest
from cipherhound.cli import main, create_parser, get_confidence_from_string
from cipherhound.core.base import DetectionConfidence


class TestParser:
    """Tests for argument parser."""
    
    def test_create_parser(self):
        """Test parser creation."""
        parser = create_parser()
        assert parser is not None
    
    def test_parse_detect_command(self):
        """Test parsing detect command."""
        parser = create_parser()
        args = parser.parse_args(["detect", "test_input"])
        assert args.command == "detect"
        assert args.input == "test_input"
    
    def test_parse_analyze_command(self):
        """Test parsing analyze command."""
        parser = create_parser()
        args = parser.parse_args(["analyze", "test_input"])
        assert args.command == "analyze"
        assert args.input == "test_input"
    
    def test_parse_list_command(self):
        """Test parsing list command."""
        parser = create_parser()
        args = parser.parse_args(["list"])
        assert args.command == "list"
    
    def test_parse_decode_command(self):
        """Test parsing decode command."""
        parser = create_parser()
        args = parser.parse_args(["decode", "SGVsbG8="])
        assert args.command == "decode"
        assert args.input == "SGVsbG8="
    
    def test_parse_with_confidence(self):
        """Test parsing with confidence option."""
        parser = create_parser()
        args = parser.parse_args(["-c", "high", "detect", "test"])
        assert args.confidence == "high"
    
    def test_parse_with_file(self):
        """Test parsing with file option."""
        parser = create_parser()
        args = parser.parse_args(["-f", "test.txt", "analyze"])
        assert args.file == "test.txt"
    
    def test_parse_no_color(self):
        """Test parsing no-color option."""
        parser = create_parser()
        args = parser.parse_args(["--no-color", "list"])
        assert args.no_color is True


class TestConfidenceConversion:
    """Tests for confidence string conversion."""
    
    def test_confidence_very_low(self):
        """Test very-low confidence conversion."""
        assert get_confidence_from_string("very-low") == DetectionConfidence.VERY_LOW
    
    def test_confidence_low(self):
        """Test low confidence conversion."""
        assert get_confidence_from_string("low") == DetectionConfidence.LOW
    
    def test_confidence_medium(self):
        """Test medium confidence conversion."""
        assert get_confidence_from_string("medium") == DetectionConfidence.MEDIUM
    
    def test_confidence_high(self):
        """Test high confidence conversion."""
        assert get_confidence_from_string("high") == DetectionConfidence.HIGH
    
    def test_confidence_very_high(self):
        """Test very-high confidence conversion."""
        assert get_confidence_from_string("very-high") == DetectionConfidence.VERY_HIGH
    
    def test_confidence_certain(self):
        """Test certain confidence conversion."""
        assert get_confidence_from_string("certain") == DetectionConfidence.CERTAIN
    
    def test_confidence_default(self):
        """Test default confidence conversion."""
        assert get_confidence_from_string("invalid") == DetectionConfidence.LOW


class TestMainFunction:
    """Tests for main CLI function."""
    
    def test_main_no_args(self):
        """Test main with no arguments."""
        result = main([])
        assert result == 0
    
    def test_main_help(self):
        """Test main with help flag."""
        with pytest.raises(SystemExit) as exc_info:
            main(["--help"])
        assert exc_info.value.code == 0
    
    def test_main_version(self):
        """Test main with version flag."""
        with pytest.raises(SystemExit) as exc_info:
            main(["--version"])
        assert exc_info.value.code == 0
    
    def test_main_list(self):
        """Test main with list command."""
        result = main(["list"])
        assert result == 0
    
    def test_main_detect_hash(self):
        """Test main with detect command on hash."""
        result = main(["-q", "detect", "5d41402abc4b2a76b9719d911017c592"])
        assert result == 0
    
    def test_main_detect_base64(self):
        """Test main with detect command on Base64."""
        result = main(["-q", "detect", "SGVsbG8gV29ybGQh"])
        assert result == 0
    
    def test_main_analyze(self):
        """Test main with analyze command."""
        result = main(["-q", "analyze", "5d41402abc4b2a76b9719d911017c592"])
        assert result == 0
    
    def test_main_decode_base64(self):
        """Test main with decode command."""
        result = main(["-q", "decode", "SGVsbG8="])
        assert result == 0
    
    def test_main_decode_hex(self):
        """Test main with decode hex command."""
        result = main(["-q", "decode", "--format", "hex", "48656c6c6f"])
        assert result == 0
    
    def test_main_no_color(self):
        """Test main with no-color option."""
        result = main(["--no-color", "list"])
        assert result == 0


class TestCLIOutput:
    """Tests for CLI output formatting."""
    
    def test_detect_type_filter(self):
        """Test detect with type filter."""
        result = main(["-q", "detect", "-t", "hash", "5d41402abc4b2a76b9719d911017c592"])
        assert result == 0
    
    def test_detect_confidence_filter(self):
        """Test detect with confidence filter."""
        result = main(["-q", "-c", "very-high", "detect", "5d41402abc4b2a76b9719d911017c592"])
        assert result == 0
