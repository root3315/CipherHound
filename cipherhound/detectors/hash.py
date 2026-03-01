"""Hash type identification module."""

import re
from typing import Any
from ..core.base import BaseDetector, DetectionMatch, DetectionConfidence


class HashIdentifier(BaseDetector):
    """
    Identifies hash types based on length and character patterns.
    
    Supports common hash algorithms: MD5, SHA-1, SHA-256, SHA-512, etc.
    """
    
    name = "hash"
    description = "Identifies hash types and hash patterns"
    
    # Hash patterns with expected lengths and confidence
    HASH_PATTERNS: dict[str, dict[str, Any]] = {
        "MD5": {
            "pattern": r"\b[a-fA-F0-9]{32}\b",
            "length": 32,
            "confidence": DetectionConfidence.HIGH,
            "description": "128-bit MD5 hash",
        },
        "SHA-1": {
            "pattern": r"\b[a-fA-F0-9]{40}\b",
            "length": 40,
            "confidence": DetectionConfidence.HIGH,
            "description": "160-bit SHA-1 hash",
        },
        "SHA-224": {
            "pattern": r"\b[a-fA-F0-9]{56}\b",
            "length": 56,
            "confidence": DetectionConfidence.MEDIUM,
            "description": "224-bit SHA-224 hash",
        },
        "SHA-256": {
            "pattern": r"\b[a-fA-F0-9]{64}\b",
            "length": 64,
            "confidence": DetectionConfidence.HIGH,
            "description": "256-bit SHA-256 hash",
        },
        "SHA-384": {
            "pattern": r"\b[a-fA-F0-9]{96}\b",
            "length": 96,
            "confidence": DetectionConfidence.HIGH,
            "description": "384-bit SHA-384 hash",
        },
        "SHA-512": {
            "pattern": r"\b[a-fA-F0-9]{128}\b",
            "length": 128,
            "confidence": DetectionConfidence.HIGH,
            "description": "512-bit SHA-512 hash",
        },
        "RIPEMD-160": {
            "pattern": r"\b[a-fA-F0-9]{40}\b",
            "length": 40,
            "confidence": DetectionConfidence.MEDIUM,
            "description": "160-bit RIPEMD-160 hash",
        },
        "Whirlpool": {
            "pattern": r"\b[a-fA-F0-9]{128}\b",
            "length": 128,
            "confidence": DetectionConfidence.LOW,
            "description": "512-bit Whirlpool hash",
        },
        "NTLM": {
            "pattern": r"\b[a-fA-F0-9]{32}\b",
            "length": 32,
            "confidence": DetectionConfidence.MEDIUM,
            "description": "NTLM hash (same format as MD5)",
        },
    }
    
    # Special hash formats with prefixes
    SPECIAL_HASH_FORMATS: dict[str, dict[str, Any]] = {
        "bcrypt": {
            "pattern": r"\$2[aby]?\$\d+\$[./A-Za-z0-9]{53}",
            "confidence": DetectionConfidence.CERTAIN,
            "description": "bcrypt password hash",
        },
        "scrypt": {
            "pattern": r"\$7\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+",
            "confidence": DetectionConfidence.CERTAIN,
            "description": "scrypt password hash",
        },
        "argon2": {
            "pattern": r"\$argon2(?:id|[aid])?\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+",
            "confidence": DetectionConfidence.CERTAIN,
            "description": "Argon2 password hash",
        },
        "PBKDF2": {
            "pattern": r"\$pbkdf2[-.]?\w*\$\d+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+",
            "confidence": DetectionConfidence.CERTAIN,
            "description": "PBKDF2 password hash",
        },
        "Django-PBKDF2": {
            "pattern": r"pbkdf2_\w+\$\d+\$[A-Za-z0-9]+\$[A-Za-z0-9]+",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "Django PBKDF2 hash",
        },
        "PHPass": {
            "pattern": r"\$P\$[./A-Za-z0-9]{31}",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "PHPass portable hash",
        },
        "MD5-Crypt": {
            "pattern": r"\$1\$[A-Za-z0-9./]{1,8}\$[A-Za-z0-9./]{22}",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "MD5-Crypt hash",
        },
        "SHA-256-Crypt": {
            "pattern": r"\$5\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{43}",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "SHA-256-Crypt hash",
        },
        "SHA-512-Crypt": {
            "pattern": r"\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "SHA-512-Crypt hash",
        },
        "SSHA": {
            "pattern": r"\{SSHA\}[A-Za-z0-9+/]+=*",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "Salted SHA-1 (LDAP)",
        },
        "SSHA512": {
            "pattern": r"\{SSHA512\}[A-Za-z0-9+/]+=*",
            "confidence": DetectionConfidence.VERY_HIGH,
            "description": "Salted SHA-512 (LDAP)",
        },
    }
    
    # Hash context patterns
    HASH_CONTEXT_PATTERNS: dict[str, dict[str, Any]] = {
        "HMAC": {
            "pattern": r"(?i)(?:hmac[ -]?(?:md5|sha\d*)|hmacsha\d*)",
            "confidence": DetectionConfidence.HIGH,
            "description": "HMAC signature",
        },
        "Hash-Label": {
            "pattern": r"(?i)(?:hash|checksum|digest)[=:\s]+([a-fA-F0-9]{32,128})",
            "confidence": DetectionConfidence.MEDIUM,
            "description": "Labeled hash value",
        },
    }
    
    def __init__(self, min_confidence: DetectionConfidence = DetectionConfidence.LOW):
        super().__init__(min_confidence)
        self._compiled_hash_patterns: dict[str, re.Pattern] = {}
        self._compiled_special: dict[str, re.Pattern] = {}
        self._compiled_context: dict[str, re.Pattern] = {}
        self._compile_patterns()
    
    def _compile_patterns(self) -> None:
        """Pre-compile all regex patterns."""
        for name, info in self.HASH_PATTERNS.items():
            try:
                self._compiled_hash_patterns[name] = re.compile(info["pattern"])
            except re.error:
                pass
        
        for name, info in self.SPECIAL_HASH_FORMATS.items():
            try:
                self._compiled_special[name] = re.compile(info["pattern"])
            except re.error:
                pass
        
        for name, info in self.HASH_CONTEXT_PATTERNS.items():
            try:
                self._compiled_context[name] = re.compile(info["pattern"])
            except re.error:
                pass
    
    def detect(self, data: str | bytes) -> list[DetectionMatch]:
        """
        Detect hash patterns in data.
        
        Args:
            data: String or bytes to analyze
        
        Returns:
            List of DetectionMatch objects for hashes found
        """
        text = self._normalize_input(data)
        matches: list[DetectionMatch] = []
        
        # Detect special hash formats first (highest priority)
        matches.extend(self._detect_special_hashes(text))
        
        # Detect standard hex hashes
        matches.extend(self._detect_hex_hashes(text))
        
        # Detect hash context patterns
        matches.extend(self._detect_hash_context(text))
        
        # Update stats
        self._stats["total_matches"] = len(matches)
        self._stats["unique_hashes"] = len(set(m.matched_text for m in matches))
        
        return self._filter_by_confidence(matches)
    
    def _detect_special_hashes(self, text: str) -> list[DetectionMatch]:
        """Detect special hash formats with prefixes."""
        matches: list[DetectionMatch] = []
        found_positions: set[tuple[int, int]] = set()
        
        for name, info in self.SPECIAL_HASH_FORMATS.items():
            pattern = self._compiled_special.get(name)
            if not pattern:
                continue
            
            for match in pattern.finditer(text):
                pos = (match.start(), match.end())
                if pos in found_positions:
                    continue
                found_positions.add(pos)
                
                detection = DetectionMatch(
                    pattern_name=name,
                    confidence=info["confidence"],
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "special_hash",
                        "description": info["description"],
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _detect_hex_hashes(self, text: str) -> list[DetectionMatch]:
        """Detect standard hex-encoded hashes."""
        matches: list[DetectionMatch] = []
        found_positions: set[tuple[int, int]] = set()
        
        for name, info in self.HASH_PATTERNS.items():
            pattern = self._compiled_hash_patterns.get(name)
            if not pattern:
                continue
            
            for match in pattern.finditer(text):
                pos = (match.start(), match.end())
                if pos in found_positions:
                    continue
                
                # Check if it's likely a hash (not just random hex)
                hex_value = match.group(0)
                if not self._is_likely_hash(hex_value):
                    continue
                
                found_positions.add(pos)
                
                detection = DetectionMatch(
                    pattern_name=name,
                    confidence=info["confidence"],
                    matched_text=hex_value,
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "hex_hash",
                        "description": info["description"],
                        "bit_length": info["length"] * 4,
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _detect_hash_context(self, text: str) -> list[DetectionMatch]:
        """Detect hash values with context labels."""
        matches: list[DetectionMatch] = []
        
        for name, info in self.HASH_CONTEXT_PATTERNS.items():
            pattern = self._compiled_context.get(name)
            if not pattern:
                continue
            
            for match in pattern.finditer(text):
                detection = DetectionMatch(
                    pattern_name=name,
                    confidence=info["confidence"],
                    matched_text=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    metadata={
                        "pattern_type": "context_hash",
                        "description": info["description"],
                    },
                )
                matches.append(detection)
        
        return matches
    
    def _is_likely_hash(self, hex_value: str) -> bool:
        """
        Heuristic check if hex string is likely a hash.
        
        Checks for hash-like properties (not all same char, etc.)
        """
        if len(hex_value) < 32:
            return False
        
        # Check for too much repetition (likely not a hash)
        unique_chars = len(set(hex_value.lower()))
        if unique_chars < 6:
            return False
        
        # Check for sequential patterns (likely not a hash)
        if hex_value.lower() in "0123456789abcdef" * 10:
            return False
        
        return True
