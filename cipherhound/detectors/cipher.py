"""Cipher and encryption pattern detection module."""

import re
from typing import Any
from ..core.base import BaseDetector, DetectionMatch, DetectionConfidence


class CipherDetector(BaseDetector):
    """
    Detects encryption patterns and cipher identifiers.
    
    Identifies common encryption markers, IV patterns, and cipher metadata.
    """
    
    name = "cipher"
    description = "Detects encryption patterns and cipher identifiers"
    
    # Patterns for various encryption schemes
    CIPHER_PATTERNS: dict[str, tuple[str, DetectionConfidence]] = {
        # AES patterns
        "AES-128": (r"(?i)(?:aes[ -]?128|aes_128|rijndael[ -]?128)", DetectionConfidence.HIGH),
        "AES-192": (r"(?i)(?:aes[ -]?192|aes_192|rijndael[ -]?192)", DetectionConfidence.HIGH),
        "AES-256": (r"(?i)(?:aes[ -]?256|aes_256|rijndael[ -]?256)", DetectionConfidence.HIGH),
        "AES-CBC": (r"(?i)aes[ -]?cbc", DetectionConfidence.HIGH),
        "AES-GCM": (r"(?i)aes[ -]?gcm", DetectionConfidence.HIGH),
        "AES-CTR": (r"(?i)aes[ -]?ctr", DetectionConfidence.HIGH),
        
        # DES patterns
        "DES": (r"(?i)\bdes\b", DetectionConfidence.MEDIUM),
        "3DES": (r"(?i)(?:3des|triple[ -]?des|des3|des-ede)", DetectionConfidence.HIGH),
        
        # RSA patterns
        "RSA": (r"(?i)(?:rsa[ -]?(?:\d+)?|rsassa|rsaes)", DetectionConfidence.HIGH),
        "RSA-2048": (r"(?i)rsa[ -]?2048", DetectionConfidence.HIGH),
        "RSA-4096": (r"(?i)rsa[ -]?4096", DetectionConfidence.HIGH),
        
        # ECC patterns
        "ECDSA": (r"(?i)\becdsa?\b", DetectionConfidence.HIGH),
        "ECDH": (r"(?i)\becdh\b", DetectionConfidence.HIGH),
        "Ed25519": (r"(?i)\bed25519\b", DetectionConfidence.VERY_HIGH),
        "Ed448": (r"(?i)\bed448\b", DetectionConfidence.VERY_HIGH),
        "Curve25519": (r"(?i)curve25519", DetectionConfidence.VERY_HIGH),
        
        # Blowfish patterns
        "Blowfish": (r"(?i)\bblowfish\b", DetectionConfidence.HIGH),
        "bcrypt": (r"(?i)\bbcrypt\b", DetectionConfidence.VERY_HIGH),
        
        # ChaCha patterns
        "ChaCha20": (r"(?i)chacha20", DetectionConfidence.VERY_HIGH),
        "ChaCha20-Poly1305": (r"(?i)chacha20[ -]?poly1305", DetectionConfidence.VERY_HIGH),
        
        # Other ciphers
        "RC4": (r"(?i)\brc4\b", DetectionConfidence.HIGH),
        "RC6": (r"(?i)\brc6\b", DetectionConfidence.HIGH),
        "Twofish": (r"(?i)\btwofish\b", DetectionConfidence.HIGH),
        "Serpent": (r"(?i)\bserpent\b", DetectionConfidence.HIGH),
        "Camellia": (r"(?i)\bcamellia\b", DetectionConfidence.HIGH),
        
        # Mode indicators
        "ECB": (r"(?i)\becb\b", DetectionConfidence.MEDIUM),
        "CBC": (r"(?i)\bcbc\b", DetectionConfidence.MEDIUM),
        "CFB": (r"(?i)\b(?:cfb|cipher[ -]?feedback)\b", DetectionConfidence.MEDIUM),
        "OFB": (r"(?i)\bofb\b", DetectionConfidence.MEDIUM),
        "GCM": (r"(?i)\bgcm\b", DetectionConfidence.HIGH),
        "CCM": (r"(?i)\bccm\b", DetectionConfidence.HIGH),
        
        # PKCS padding
        "PKCS5": (r"(?i)pkcs5", DetectionConfidence.HIGH),
        "PKCS7": (r"(?i)pkcs7", DetectionConfidence.HIGH),
        
        # OpenSSL markers
        "OpenSSL-Header": (r"Salted__", DetectionConfidence.VERY_HIGH),
        "OpenSSL-EVP": (r"(?i)\bevpi?\b", DetectionConfidence.HIGH),
    }
    
    # IV/Nonce patterns (16 bytes hex = 32 chars, 12 bytes = 24 chars)
    IV_PATTERNS = [
        (r"(?i)(?:iv|nonce|initialization[ -]?vector)[=:\s]+([a-f0-9]{24,32})", DetectionConfidence.HIGH),
        (r"(?i)(?:iv|nonce)[=:\s]+([a-f0-9]{16})", DetectionConfidence.MEDIUM),
    ]
    
    # Encrypted data markers
    ENCRYPTED_MARKERS = [
        (r"(?i)(?:encrypted|enciphered|cipher)[=:\s]+([a-f0-9]{32,})", DetectionConfidence.MEDIUM),
        (r"-----BEGIN (?:RSA )?ENCRYPTED PRIVATE KEY-----", DetectionConfidence.CERTAIN),
        (r"-----BEGIN ENCRYPTED PRIVATE KEY-----", DetectionConfidence.CERTAIN),
    ]
    
    def __init__(self, min_confidence: DetectionConfidence = DetectionConfidence.LOW):
        super().__init__(min_confidence)
        self._compiled_patterns: dict[str, re.Pattern] = {}
        self._compile_patterns()
    
    def _compile_patterns(self) -> None:
        """Pre-compile regex patterns for performance."""
        for name, (pattern, _) in self.CIPHER_PATTERNS.items():
            try:
                self._compiled_patterns[name] = re.compile(pattern)
            except re.error:
                pass
    
    def detect(self, data: str | bytes) -> list[DetectionMatch]:
        """
        Detect cipher patterns in data.
        
        Args:
            data: String or bytes to analyze
        
        Returns:
            List of DetectionMatch objects for cipher patterns found
        """
        text = self._normalize_input(data)
        matches: list[DetectionMatch] = []
        
        # Detect cipher identifiers
        matches.extend(self._detect_cipher_patterns(text))
        
        # Detect IV/nonce patterns
        matches.extend(self._detect_iv_patterns(text))
        
        # Detect encrypted data markers
        matches.extend(self._detect_encrypted_markers(text))
        
        # Update stats
        self._stats["total_matches"] = len(matches)
        self._stats["patterns_checked"] = len(self.CIPHER_PATTERNS)
        
        return self._filter_by_confidence(matches)
    
    def _detect_cipher_patterns(self, text: str) -> list[DetectionMatch]:
        """Detect cipher algorithm identifiers."""
        matches: list[DetectionMatch] = []
        
        for name, (pattern, confidence) in self.CIPHER_PATTERNS.items():
            compiled = self._compiled_patterns.get(name)
            if not compiled:
                continue
            
            for match in compiled.finditer(text):
                detection = DetectionMatch(
                    pattern_name=name,
                    confidence=confidence,
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={"pattern_type": "cipher_identifier"},
                )
                matches.append(detection)
        
        return matches
    
    def _detect_iv_patterns(self, text: str) -> list[DetectionMatch]:
        """Detect IV/nonce patterns."""
        matches: list[DetectionMatch] = []
        
        for pattern, confidence in self.IV_PATTERNS:
            for match in re.finditer(pattern, text):
                iv_value = match.group(1) if match.lastindex else match.group(0)
                detection = DetectionMatch(
                    pattern_name="IV/Nonce",
                    confidence=confidence,
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "initialization_vector",
                        "iv_value": iv_value,
                        "iv_length_bytes": len(iv_value) // 2,
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _detect_encrypted_markers(self, text: str) -> list[DetectionMatch]:
        """Detect encrypted data markers."""
        matches: list[DetectionMatch] = []
        
        for pattern, confidence in self.ENCRYPTED_MARKERS:
            for match in re.finditer(pattern, text):
                detection = DetectionMatch(
                    pattern_name="Encrypted Data",
                    confidence=confidence,
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={"pattern_type": "encrypted_marker"},
                )
                matches.append(detection)
        
        return matches
