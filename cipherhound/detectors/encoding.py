"""Encoding detection module for Base64, hex, and other encodings."""

import re
import base64
from typing import Any
from ..core.base import BaseDetector, DetectionMatch, DetectionConfidence


class EncodingDetector(BaseDetector):
    """
    Detects various encoding schemes in data.
    
    Supports: Base64, Base32, Base16 (hex), URL encoding, etc.
    """
    
    name = "encoding"
    description = "Detects encoding schemes like Base64, hex, URL encoding"
    
    # Base64 patterns
    BASE64_PATTERN = r"(?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
    BASE64_URL_PATTERN = r"(?:[A-Za-z0-9_-]{4}){2,}(?:[A-Za-z0-9_-]{2}==|[A-Za-z0-9_-]{3}=)?"
    
    # Base32 pattern
    BASE32_PATTERN = r"(?:[A-Z2-7]{8}){2,}(?:[A-Z2-7]{2,6}=?)?"
    
    # Hex patterns
    HEX_PATTERN_CONTINUOUS = r"(?:[0-9a-fA-F]{2}){8,}"
    HEX_PATTERN_PREFIXED = r"(?:0x)?[0-9a-fA-F]{16,}"
    
    # URL encoding - allows non-% characters between encoded sequences
    URL_ENCODED_PATTERN = r"(?:[^%]*%[0-9a-fA-F]{2}){3,}"
    
    # PEM markers
    PEM_PATTERNS = {
        "RSA-Private": r"-----BEGIN RSA PRIVATE KEY-----",
        "RSA-Public": r"-----BEGIN RSA PUBLIC KEY-----",
        "EC-Private": r"-----BEGIN EC PRIVATE KEY-----",
        "Private-Key": r"-----BEGIN PRIVATE KEY-----",
        "Public-Key": r"-----BEGIN PUBLIC KEY-----",
        "Certificate": r"-----BEGIN CERTIFICATE-----",
        "OpenSSH-Key": r"-----BEGIN OPENSSH PRIVATE KEY-----",
        "PGP": r"-----BEGIN PGP",
        "SSH-RSA": r"ssh-rsa",
        "SSH-ED25519": r"ssh-ed25519",
        "SSH-ECDSA": r"ecdsa-sha2-",
    }
    
    # Encoding context patterns
    ENCODING_CONTEXT = {
        "Base64-Data": r"(?i)(?:base64|b64)[=:\s]+([A-Za-z0-9+/=]{20,})",
        "Hex-Data": r"(?i)(?:hex|0x)[=:\s]+([0-9a-fA-F]{16,})",
        "Binary-Data": r"(?i)(?:binary|bin)[=:\s]+([01]{32,})",
    }
    
    def __init__(self, min_confidence: DetectionConfidence = DetectionConfidence.LOW):
        super().__init__(min_confidence)
        self._base64_regex = re.compile(self.BASE64_PATTERN)
        self._base64_url_regex = re.compile(self.BASE64_URL_PATTERN)
        self._base32_regex = re.compile(self.BASE32_PATTERN)
        self._hex_cont_regex = re.compile(self.HEX_PATTERN_CONTINUOUS)
        self._hex_pref_regex = re.compile(self.HEX_PATTERN_PREFIXED)
        self._url_encoded_regex = re.compile(self.URL_ENCODED_PATTERN)
        self._pem_regexes: dict[str, re.Pattern] = {}
        self._context_regexes: dict[str, re.Pattern] = {}
        self._compile_patterns()
    
    def _compile_patterns(self) -> None:
        """Compile PEM and context patterns."""
        for name, pattern in self.PEM_PATTERNS.items():
            try:
                self._pem_regexes[name] = re.compile(pattern)
            except re.error:
                pass
        
        for name, pattern in self.ENCODING_CONTEXT.items():
            try:
                self._context_regexes[name] = re.compile(pattern)
            except re.error:
                pass
    
    def detect(self, data: str | bytes) -> list[DetectionMatch]:
        """
        Detect encoding patterns in data.
        
        Args:
            data: String or bytes to analyze
        
        Returns:
            List of DetectionMatch objects for encodings found
        """
        text = self._normalize_input(data)
        matches: list[DetectionMatch] = []
        
        # Detect PEM markers (highest confidence)
        matches.extend(self._detect_pem_markers(text))
        
        # Detect Base64
        matches.extend(self._detect_base64(text))
        
        # Detect Base32
        matches.extend(self._detect_base32(text))
        
        # Detect hex encoding
        matches.extend(self._detect_hex(text))
        
        # Detect URL encoding
        matches.extend(self._detect_url_encoding(text))
        
        # Detect encoding context patterns
        matches.extend(self._detect_encoding_context(text))
        
        # Update stats
        self._stats["total_matches"] = len(matches)
        self._stats["encoding_types"] = len(set(m.pattern_name for m in matches))
        
        return self._filter_by_confidence(matches)
    
    def _detect_pem_markers(self, text: str) -> list[DetectionMatch]:
        """Detect PEM-formatted data markers."""
        matches: list[DetectionMatch] = []
        
        for name, pattern in self._pem_regexes.items():
            for match in pattern.finditer(text):
                confidence = DetectionConfidence.CERTAIN if "KEY" in name or "CERTIFICATE" in name else DetectionConfidence.VERY_HIGH
                
                detection = DetectionMatch(
                    pattern_name=f"PEM-{name}",
                    confidence=confidence,
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "pem_marker",
                        "encoding": "Base64",
                        "format": "PEM",
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _detect_base64(self, text: str) -> list[DetectionMatch]:
        """Detect Base64 encoded data."""
        matches: list[DetectionMatch] = []
        
        # Standard Base64
        for match in self._base64_regex.finditer(text):
            encoded = match.group(0)
            confidence = self._calculate_base64_confidence(encoded)
            
            if confidence.value >= self.min_confidence.value:
                detection = DetectionMatch(
                    pattern_name="Base64",
                    confidence=confidence,
                    matched_text=encoded[:100] + ("..." if len(encoded) > 100 else ""),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "base64",
                        "encoding": "Base64",
                        "encoded_length": len(encoded),
                        "decoded_length": self._safe_base64_decode(encoded),
                        "is_url_safe": False,
                    },
                )
                matches.append(detection)
        
        # URL-safe Base64
        for match in self._base64_url_regex.finditer(text):
            encoded = match.group(0)
            if "-" in encoded or "_" in encoded:
                detection = DetectionMatch(
                    pattern_name="Base64-URL",
                    confidence=DetectionConfidence.HIGH,
                    matched_text=encoded[:100] + ("..." if len(encoded) > 100 else ""),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "base64",
                        "encoding": "Base64-URL",
                        "encoded_length": len(encoded),
                        "is_url_safe": True,
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _detect_base32(self, text: str) -> list[DetectionMatch]:
        """Detect Base32 encoded data."""
        matches: list[DetectionMatch] = []
        
        for match in self._base32_regex.finditer(text):
            encoded = match.group(0)
            
            # Verify it's valid Base32
            try:
                base64.b32decode(encoded.upper(), casefold=True)
                confidence = DetectionConfidence.HIGH
            except Exception:
                confidence = DetectionConfidence.LOW
            
            detection = DetectionMatch(
                pattern_name="Base32",
                confidence=confidence,
                matched_text=encoded,
                start_pos=match.start(),
                end_pos=match.end(),
                metadata={
                    "pattern_type": "base32",
                    "encoding": "Base32",
                    "encoded_length": len(encoded),
                },
            )
            matches.append(detection)
        
        return matches
    
    def _detect_hex(self, text: str) -> list[DetectionMatch]:
        """Detect hex-encoded data."""
        matches: list[DetectionMatch] = []
        
        # Continuous hex
        for match in self._hex_cont_regex.finditer(text):
            encoded = match.group(0)
            detection = DetectionMatch(
                pattern_name="Hex",
                confidence=DetectionConfidence.MEDIUM,
                matched_text=encoded[:50] + ("..." if len(encoded) > 50 else ""),
                start_pos=match.start(),
                end_pos=match.end(),
                metadata={
                    "pattern_type": "hex",
                    "encoding": "Base16",
                    "encoded_length": len(encoded),
                    "byte_length": len(encoded) // 2,
                },
            )
            matches.append(detection)
        
        # Prefixed hex
        for match in self._hex_pref_regex.finditer(text):
            encoded = match.group(0)
            if not encoded.lower().startswith("0x"):
                continue
            
            detection = DetectionMatch(
                pattern_name="Hex-0x",
                confidence=DetectionConfidence.HIGH,
                matched_text=encoded[:50] + ("..." if len(encoded) > 50 else ""),
                start_pos=match.start(),
                end_pos=match.end(),
                metadata={
                    "pattern_type": "hex",
                    "encoding": "Base16",
                    "encoded_length": len(encoded),
                    "has_prefix": True,
                },
            )
            matches.append(detection)
        
        return matches
    
    def _detect_url_encoding(self, text: str) -> list[DetectionMatch]:
        """Detect URL-encoded data."""
        matches: list[DetectionMatch] = []
        
        for match in self._url_encoded_regex.finditer(text):
            encoded = match.group(0)
            detection = DetectionMatch(
                pattern_name="URL-Encoded",
                confidence=DetectionConfidence.HIGH,
                matched_text=encoded[:50] + ("..." if len(encoded) > 50 else ""),
                start_pos=match.start(),
                end_pos=match.end(),
                metadata={
                    "pattern_type": "url_encoding",
                    "encoding": "Percent",
                    "encoded_length": len(encoded),
                },
            )
            matches.append(detection)
        
        return matches
    
    def _detect_encoding_context(self, text: str) -> list[DetectionMatch]:
        """Detect encoding with context labels."""
        matches: list[DetectionMatch] = []
        
        for name, pattern in self._context_regexes.items():
            for match in pattern.finditer(text):
                detection = DetectionMatch(
                    pattern_name=name,
                    confidence=DetectionConfidence.VERY_HIGH,
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "context_encoding",
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _calculate_base64_confidence(self, encoded: str) -> DetectionConfidence:
        """Calculate confidence level for Base64 detection."""
        # Try to decode
        try:
            decoded = base64.b64decode(encoded, validate=True)
            # Check if decoded looks like valid data
            if decoded and all(32 <= b < 127 or b in (9, 10, 13) for b in decoded):
                return DetectionConfidence.VERY_HIGH
            elif decoded:
                return DetectionConfidence.HIGH
        except Exception:
            pass
        
        # Length-based confidence
        if len(encoded) >= 100:
            return DetectionConfidence.HIGH
        elif len(encoded) >= 40:
            return DetectionConfidence.MEDIUM
        else:
            return DetectionConfidence.LOW
    
    def _safe_base64_decode(self, encoded: str) -> int | None:
        """Safely attempt Base64 decode and return length."""
        try:
            decoded = base64.b64decode(encoded, validate=True)
            return len(decoded)
        except Exception:
            return None
