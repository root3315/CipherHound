"""Utilities for CipherHound."""

import hashlib
import binascii
import base64
from typing import Any


def compute_hash(data: str | bytes, algorithm: str = "sha256") -> str:
    """
    Compute hash of data.
    
    Args:
        data: Input data to hash
        algorithm: Hash algorithm (md5, sha1, sha256, sha512)
    
    Returns:
        Hex-encoded hash string
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    
    h = hashlib.new(algorithm)
    h.update(data)
    return h.hexdigest()


def is_valid_base64(s: str) -> bool:
    """Check if string is valid Base64."""
    try:
        if len(s) % 4 != 0:
            return False
        base64.b64decode(s, validate=True)
        return True
    except Exception:
        return False


def is_valid_hex(s: str) -> bool:
    """Check if string is valid hexadecimal."""
    try:
        bytes.fromhex(s)
        return len(s) % 2 == 0
    except Exception:
        return False


def is_valid_base32(s: str) -> bool:
    """Check if string is valid Base32."""
    try:
        base64.b32decode(s.upper(), casefold=True)
        return True
    except Exception:
        return False


def entropy(data: str | bytes) -> float:
    """
    Calculate Shannon entropy of data.
    
    High entropy (>7.5 for bytes) suggests encryption or compression.
    
    Args:
        data: Input data
    
    Returns:
        Entropy value (0-8 for byte data)
    """
    import math
    
    if isinstance(data, str):
        data = data.encode("utf-8")
    
    if not data:
        return 0.0
    
    # Count byte frequencies
    freq: dict[int, int] = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    
    # Calculate entropy
    length = len(data)
    entropy_val = 0.0
    for count in freq.values():
        if count > 0:
            p = count / length
            entropy_val -= p * math.log2(p)
    
    return entropy_val


def is_high_entropy(data: str | bytes, threshold: float = 7.0) -> bool:
    """
    Check if data has high entropy (suggesting encryption).
    
    Args:
        data: Input data
        threshold: Entropy threshold (default 7.0)
    
    Returns:
        True if entropy exceeds threshold
    """
    return entropy(data) >= threshold


def detect_byte_order_mark(data: bytes) -> str | None:
    """
    Detect BOM in byte data.
    
    Args:
        data: Byte data to check
    
    Returns:
        BOM type string or None
    """
    boms = {
        b"\xef\xbb\xbf": "UTF-8",
        b"\xff\xfe": "UTF-16-LE",
        b"\xfe\xff": "UTF-16-BE",
        b"\xff\xfe\x00\x00": "UTF-32-LE",
        b"\x00\x00\xfe\xff": "UTF-32-BE",
    }
    
    for bom, encoding in boms.items():
        if data.startswith(bom):
            return encoding
    return None


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """
    XOR data with key (repeating key if shorter than data).
    
    Args:
        data: Input bytes
        key: XOR key bytes
    
    Returns:
        XOR'd bytes
    """
    if not key:
        return data
    
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def frequency_analysis(data: str | bytes) -> dict[str, float]:
    """
    Perform character frequency analysis.
    
    Useful for detecting simple substitution ciphers.
    
    Args:
        data: Input data
    
    Returns:
        Dictionary of character frequencies
    """
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    
    if not data:
        return {}
    
    freq: dict[str, int] = {}
    for char in data.lower():
        if char.isalpha():
            freq[char] = freq.get(char, 0) + 1
    
    total = sum(freq.values())
    if total == 0:
        return {}
    
    return {char: count / total for char, count in freq.items()}


def detect_possible_xor(data: bytes) -> list[dict[str, Any]]:
    """
    Attempt to detect XOR-encrypted data and find potential keys.

    Args:
        data: Potentially XOR-encrypted bytes

    Returns:
        List of potential key findings (sorted by likelihood)
    """
    findings: list[dict[str, Any]] = []

    # Try single-byte XOR keys
    for key_byte in range(256):
        key = bytes([key_byte])
        decoded = xor_bytes(data, key)

        # Check if result looks like ASCII text
        try:
            text = decoded.decode("ascii")
            if not text:
                continue
            
            # Score the result based on how "text-like" it is
            is_printable = text.isprintable()
            alpha_count = sum(1 for c in text if c.isalpha())
            space_count = sum(1 for c in text if c.isspace())
            
            # Better scoring: prefer printable text with letters
            score = 0
            if is_printable:
                score += 10
            if alpha_count > 0:
                score += alpha_count * 2
            if space_count > 0:
                score += 5  # Spaces suggest natural language
            
            if score > 0:
                findings.append({
                    "key": hex(key_byte),
                    "decoded": text[:100],
                    "confidence": "high" if is_printable and alpha_count > len(text) * 0.5 else "medium",
                    "score": score,
                })
        except Exception:
            pass

    # Sort by score and return top results
    findings.sort(key=lambda x: x["score"], reverse=True)
    return findings[:10]  # Limit results


def bytes_to_pem(data: bytes, label: str = "DATA") -> str:
    """
    Encode bytes as PEM format.
    
    Args:
        data: Binary data
        label: PEM label
    
    Returns:
        PEM-formatted string
    """
    b64 = base64.b64encode(data).decode("ascii")
    lines = [f"-----BEGIN {label}-----"]
    for i in range(0, len(b64), 64):
        lines.append(b64[i:i+64])
    lines.append(f"-----END {label}-----")
    return "\n".join(lines)


def pem_to_bytes(pem: str) -> bytes:
    """
    Extract binary data from PEM format.
    
    Args:
        pem: PEM-formatted string
    
    Returns:
        Binary data
    """
    lines = pem.strip().split("\n")
    b64_data = "".join(line for line in lines if not line.startswith("-----"))
    return base64.b64decode(b64_data)
