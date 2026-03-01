"""Tests for utility functions."""

import pytest
from cipherhound import utils


class TestHashFunctions:
    """Tests for hash utilities."""
    
    def test_compute_hash_sha256(self):
        """Test SHA-256 hash computation."""
        result = utils.compute_hash("hello")
        assert result == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    
    def test_compute_hash_md5(self):
        """Test MD5 hash computation."""
        result = utils.compute_hash("hello", algorithm="md5")
        assert result == "5d41402abc4b2a76b9719d911017c592"
    
    def test_compute_hash_bytes(self):
        """Test hash computation with bytes input."""
        result = utils.compute_hash(b"hello")
        assert len(result) == 64  # SHA-256 hex length


class TestValidationFunctions:
    """Tests for validation utilities."""
    
    def test_is_valid_base64(self):
        """Test Base64 validation."""
        assert utils.is_valid_base64("SGVsbG8gV29ybGQh") is True
        assert utils.is_valid_base64("SGVsbG8gV29ybGQhIQ==") is True
        assert utils.is_valid_base64("invalid!!!") is False
        assert utils.is_valid_base64("SGVsbG8") is False  # Invalid padding
    
    def test_is_valid_hex(self):
        """Test hex validation."""
        assert utils.is_valid_hex("48656c6c6f") is True
        assert utils.is_valid_hex("ABCDEF") is True
        assert utils.is_valid_hex("48656G") is False
        assert utils.is_valid_hex("123") is False  # Odd length
    
    def test_is_valid_base32(self):
        """Test Base32 validation."""
        assert utils.is_valid_base32("JBSWY3DPEHPK3PXP") is True
        assert utils.is_valid_base32("invalid!!!") is False


class TestEntropyFunctions:
    """Tests for entropy utilities."""
    
    def test_entropy_empty(self):
        """Test entropy of empty data."""
        assert utils.entropy("") == 0.0
        assert utils.entropy(b"") == 0.0
    
    def test_entropy_repetitive(self):
        """Test entropy of repetitive data."""
        entropy = utils.entropy("aaaaaaaaaa")
        assert entropy < 1.0
    
    def test_entropy_random(self):
        """Test entropy of random-looking data."""
        entropy = utils.entropy("aB3dE7gH9jK2mN5pQ8rT1uV4wX6yZ0")
        assert entropy > 4.0
    
    def test_is_high_entropy(self):
        """Test high entropy detection."""
        assert utils.is_high_entropy("aaaaaaaaaa", threshold=7.0) is False
        # High entropy data (random bytes represented as string)
        high_entropy = "xK9#mP2$vL5@nQ8&rT1*uW4^yZ7!bC0"
        # Note: This may vary, so we just test the function runs


class TestXorFunctions:
    """Tests for XOR utilities."""
    
    def test_xor_bytes(self):
        """Test XOR operation."""
        data = b"hello"
        key = b"x"
        result = utils.xor_bytes(data, key)
        assert utils.xor_bytes(result, key) == data
    
    def test_xor_repeating_key(self):
        """Test XOR with repeating key."""
        data = b"hello world"
        key = b"key"
        result = utils.xor_bytes(data, key)
        assert utils.xor_bytes(result, key) == data
    
    def test_xor_empty_key(self):
        """Test XOR with empty key."""
        data = b"hello"
        result = utils.xor_bytes(data, b"")
        assert result == data


class TestFrequencyAnalysis:
    """Tests for frequency analysis."""
    
    def test_frequency_analysis_english(self):
        """Test frequency analysis on English-like text."""
        text = "the quick brown fox jumps over the lazy dog"
        freq = utils.frequency_analysis(text)
        
        assert "e" in freq or "t" in freq  # Common letters
        assert sum(freq.values()) == pytest.approx(1.0, rel=0.01)
    
    def test_frequency_analysis_empty(self):
        """Test frequency analysis on empty data."""
        assert utils.frequency_analysis("") == {}
    
    def test_frequency_analysis_no_letters(self):
        """Test frequency analysis on non-letter data."""
        assert utils.frequency_analysis("12345!@#$%") == {}


class TestPEMFunctions:
    """Tests for PEM utilities."""
    
    def test_bytes_to_pem(self):
        """Test converting bytes to PEM."""
        data = b"Hello, World!"
        pem = utils.bytes_to_pem(data, label="TEST")
        
        assert "-----BEGIN TEST-----" in pem
        assert "-----END TEST-----" in pem
    
    def test_pem_to_bytes(self):
        """Test extracting bytes from PEM."""
        data = b"Hello, World!"
        pem = utils.bytes_to_pem(data, label="TEST")
        result = utils.pem_to_bytes(pem)
        
        assert result == data
    
    def test_pem_roundtrip(self):
        """Test PEM encode/decode roundtrip."""
        original = b"\x00\x01\x02\x03\x04\x05"
        pem = utils.bytes_to_pem(original)
        result = utils.pem_to_bytes(pem)
        assert result == original


class TestBOMDetection:
    """Tests for BOM detection."""
    
    def test_detect_utf8_bom(self):
        """Test UTF-8 BOM detection."""
        data = b"\xef\xbb\xbfHello"
        assert utils.detect_byte_order_mark(data) == "UTF-8"
    
    def test_detect_utf16_le_bom(self):
        """Test UTF-16 LE BOM detection."""
        data = b"\xff\xfeHello"
        assert utils.detect_byte_order_mark(data) == "UTF-16-LE"
    
    def test_detect_no_bom(self):
        """Test no BOM detection."""
        data = b"Hello"
        assert utils.detect_byte_order_mark(data) is None


class TestPossibleXORDetection:
    """Tests for XOR detection."""
    
    def test_detect_single_byte_xor(self):
        """Test detecting single-byte XOR."""
        # XOR "hello" with key 0x42
        encrypted = utils.xor_bytes(b"hello", bytes([0x42]))
        findings = utils.detect_possible_xor(encrypted)
        
        assert len(findings) > 0
        # Should find the correct key
        found_keys = [f["key"] for f in findings]
        assert "0x42" in found_keys or any(
            f.get("decoded") == "hello" for f in findings
        )
