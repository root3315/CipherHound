"""Tests for detector modules."""

import pytest
from cipherhound.core.base import DetectionConfidence
from cipherhound.detectors.cipher import CipherDetector
from cipherhound.detectors.hash import HashIdentifier
from cipherhound.detectors.encoding import EncodingDetector


class TestCipherDetector:
    """Tests for CipherDetector."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.detector = CipherDetector()
    
    def test_detect_aes_patterns(self):
        """Test AES pattern detection."""
        results = self.detector.detect("AES-256-CBC encryption")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "AES-256" in pattern_names or "AES-CBC" in pattern_names
    
    def test_detect_rsa_patterns(self):
        """Test RSA pattern detection."""
        results = self.detector.detect("RSA-2048 key exchange")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "RSA" in pattern_names or "RSA-2048" in pattern_names
    
    def test_detect_ecc_patterns(self):
        """Test ECC pattern detection."""
        results = self.detector.detect("Ed25519 signature")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "Ed25519" in pattern_names
    
    def test_detect_openssl_header(self):
        """Test OpenSSL header detection."""
        results = self.detector.detect(b"Salted__" + b"\x00" * 16)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "OpenSSL-Header" in pattern_names
    
    def test_detect_iv_pattern(self):
        """Test IV pattern detection."""
        results = self.detector.detect("iv=0123456789abcdef0123456789abcdef")
        assert len(results) > 0
    
    def test_detect_encrypted_marker(self):
        """Test encrypted data marker detection."""
        data = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
        results = self.detector.detect(data)
        assert len(results) > 0
    
    def test_min_confidence_filter(self):
        """Test minimum confidence filtering."""
        detector = CipherDetector(min_confidence=DetectionConfidence.VERY_HIGH)
        results = detector.detect("some cipher text")
        for result in results:
            assert result.confidence.value >= DetectionConfidence.VERY_HIGH.value


class TestHashIdentifier:
    """Tests for HashIdentifier."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.detector = HashIdentifier()
    
    def test_detect_md5(self):
        """Test MD5 hash detection."""
        # MD5 of "hello"
        results = self.detector.detect("5d41402abc4b2a76b9719d911017c592")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "MD5" in pattern_names
    
    def test_detect_sha1(self):
        """Test SHA-1 hash detection."""
        # SHA-1 of "hello"
        results = self.detector.detect("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "SHA-1" in pattern_names
    
    def test_detect_sha256(self):
        """Test SHA-256 hash detection."""
        # SHA-256 of "hello"
        results = self.detector.detect(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "SHA-256" in pattern_names
    
    def test_detect_sha512(self):
        """Test SHA-512 hash detection."""
        # SHA-512 of "hello" (truncated for readability)
        sha512 = (
            "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca7"
            "2323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"
        )
        results = self.detector.detect(sha512)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "SHA-512" in pattern_names
    
    def test_detect_bcrypt(self):
        """Test bcrypt hash detection."""
        bcrypt_hash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
        results = self.detector.detect(bcrypt_hash)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "bcrypt" in pattern_names
    
    def test_detect_argon2(self):
        """Test Argon2 hash detection."""
        argon2_hash = (
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        )
        results = self.detector.detect(argon2_hash)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "argon2" in pattern_names
    
    def test_detect_ssha(self):
        """Test SSHA hash detection."""
        ssha_hash = "{SSHA}W6Fk4H+KxL3bN9mP2qR5sT8uV0wX1yZ2"
        results = self.detector.detect(ssha_hash)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "SSHA" in pattern_names
    
    def test_hmac_detection(self):
        """Test HMAC pattern detection."""
        results = self.detector.detect("hmac-sha256 signature")
        assert len(results) > 0


class TestEncodingDetector:
    """Tests for EncodingDetector."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.detector = EncodingDetector()
    
    def test_detect_base64(self):
        """Test Base64 detection."""
        results = self.detector.detect("SGVsbG8gV29ybGQh")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "Base64" in pattern_names
    
    def test_detect_base64_url(self):
        """Test URL-safe Base64 detection."""
        results = self.detector.detect("SGVsbG8gV29ybGQh_abc-def")
        assert len(results) > 0
    
    def test_detect_base32(self):
        """Test Base32 detection."""
        results = self.detector.detect("JBSWY3DPEHPK3PXP")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "Base32" in pattern_names
    
    def test_detect_hex(self):
        """Test hex detection."""
        results = self.detector.detect("48656c6c6f20576f726c6421")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "Hex" in pattern_names
    
    def test_detect_hex_prefix(self):
        """Test hex with 0x prefix detection."""
        results = self.detector.detect("0x48656c6c6f20576f726c6421")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "Hex-0x" in pattern_names
    
    def test_detect_url_encoding(self):
        """Test URL encoding detection."""
        results = self.detector.detect("hello%20world%21%3F")
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert "URL-Encoded" in pattern_names
    
    def test_detect_pem_rsa_key(self):
        """Test PEM RSA key detection."""
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."
        results = self.detector.detect(pem)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert any("PEM" in name for name in pattern_names)
    
    def test_detect_pem_certificate(self):
        """Test PEM certificate detection."""
        pem = "-----BEGIN CERTIFICATE-----\nMIID..."
        results = self.detector.detect(pem)
        assert len(results) > 0
    
    def test_detect_ssh_key(self):
        """Test SSH key detection."""
        ssh_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ..."
        results = self.detector.detect(ssh_key)
        assert len(results) > 0
        pattern_names = [r.pattern_name for r in results]
        assert any("SSH" in name for name in pattern_names)


class TestDetectorIntegration:
    """Integration tests for multiple detectors."""
    
    def test_mixed_content(self):
        """Test detection in mixed content."""
        from cipherhound.core.engine import DetectionEngine
        
        engine = DetectionEngine()
        
        # Content with multiple patterns
        content = """
        Password hash (SHA-256): 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        Encrypted with AES-256-GCM
        Base64 token: SGVsbG8gV29ybGQh
        """
        
        results = engine.detect(content)
        assert len(results) >= 3
        
        pattern_types = set(r.detector_type for r in results)
        assert "hash" in pattern_types
        assert "cipher" in pattern_types
        assert "encoding" in pattern_types
    
    def test_bytes_input(self):
        """Test detection with bytes input."""
        from cipherhound.core.engine import DetectionEngine
        
        engine = DetectionEngine()
        results = engine.detect(b"5d41402abc4b2a76b9719d911017c592")
        assert len(results) > 0
