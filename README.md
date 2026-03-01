# CipherHound

**Cryptographic Analysis and Detection Tool for Security Researchers**

![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

CipherHound is a professional, modular Python tool designed for security researchers, penetration testers, and CTF players to identify encryption schemes, hash types, encodings, and perform cryptographic analysis.

## Features

### 🔍 Detection Capabilities

- **Cipher Detection**: Identifies encryption algorithm markers (AES, RSA, ECC, ChaCha20, etc.)
- **Hash Identification**: Recognizes 20+ hash types including MD5, SHA family, bcrypt, Argon2, and more
- **Encoding Detection**: Detects Base64, Base32, Hex, URL encoding, and PEM formats

### 🛠️ Analysis Tools

- Shannon entropy calculation for encryption detection
- Character frequency analysis for cipher identification
- XOR key discovery for simple encryption
- BOM (Byte Order Mark) detection
- PEM encoding/decoding utilities

### 🎯 Key Features

- **Plugin Architecture**: Extensible detector system
- **Confidence Scoring**: Results ranked by detection confidence
- **Multiple Output Formats**: CLI, JSON, detailed reports
- **Bytes & String Support**: Works with both input types
- **Context Awareness**: Provides surrounding context for matches

## Installation

### From Source

```bash
git clone https://github.com/yourusername/cipherhound.git
cd cipherhound
pip install -e .
```

### Using pip

```bash
pip install cipherhound
```

## Quick Start

### Command Line

```bash
# Detect patterns in a string
cipherhound detect "5d41402abc4b2a76b9719d911017c592"

# Analyze a file comprehensively
cipherhound analyze -f secrets.txt

# List available detectors
cipherhound list

# Decode an encoded string
cipherhound decode "SGVsbG8gV29ybGQh"

# High confidence only
cipherhound -c high detect "input_string"
```

### Python API

```python
from cipherhound import detect, analyze, CipherDetector, HashIdentifier

# Quick detection
results = detect("5d41402abc4b2a76b9719d911017c592")
for result in results:
    print(f"{result.pattern_name}: {result.confidence.name}")

# Comprehensive analysis
report = analyze("SGVsbG8gV29ybGQh", detailed=True)
print(report["summary"])

# Use specific detector
detector = HashIdentifier()
matches = detector.detect("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
```

## CLI Usage

```
usage: cipherhound [-h] [-v] [--no-color] [-q] [-c {very-low,low,medium,high,very-high,certain}]
                   [-f FILE] [-o OUTPUT] [--detailed]
                   {detect,analyze,list,decode} ...

CipherHound - Cryptographic Analysis and Detection Tool

Commands:
  detect    Detect cryptographic patterns in input
  analyze   Perform comprehensive analysis
  list      List available detectors
  decode    Attempt to decode detected encodings

Options:
  -h, --help            Show help message
  -v, --version         Show version
  --no-color            Disable colored output
  -q, --quiet           Suppress banner output
  -c, --confidence      Minimum confidence level (default: low)
  -f, --file FILE       Input file to analyze
  -o, --output FILE     Output file for JSON results
  --detailed            Include detailed statistics
```

## Supported Detections

### Hash Types
| Hash | Pattern | Confidence |
|------|---------|------------|
| MD5 | 32 hex chars | High |
| SHA-1 | 40 hex chars | High |
| SHA-256 | 64 hex chars | High |
| SHA-512 | 128 hex chars | High |
| bcrypt | `$2a$...` | Certain |
| Argon2 | `$argon2...` | Certain |
| PBKDF2 | `$pbkdf2...` | Certain |
| SSHA | `{SSHA}...` | Very High |

### Cipher Identifiers
- AES (128/192/256, CBC/GCM/CTR modes)
- RSA (with key sizes)
- ECC (ECDSA, ECDH, Ed25519, Curve25519)
- ChaCha20-Poly1305
- DES/3DES
- Blowfish/bcrypt
- Twofish, Serpent, Camellia

### Encodings
- Base64 (standard and URL-safe)
- Base32
- Hex (with/without 0x prefix)
- URL/Percent encoding
- PEM (keys, certificates, SSH)

## API Reference

### Core Classes

```python
from cipherhound.core.engine import DetectionEngine
from cipherhound.core.base import DetectionConfidence, BaseDetector
from cipherhound.core.result import AnalysisResult, AnalysisReport
```

### DetectionEngine

```python
engine = DetectionEngine(
    min_confidence=DetectionConfidence.HIGH,
    enabled_detectors=["hash", "encoding"],
    max_results=50,
    include_context=True,
)

# Detect patterns
results = engine.detect(data)

# Full analysis
report = engine.analyze(data, detailed=True)

# Register custom detector
engine.register_detector(my_detector)
```

### Utilities

```python
from cipherhound import utils

# Hash computation
utils.compute_hash("data", algorithm="sha256")

# Validation
utils.is_valid_base64("SGVsbG8=")
utils.is_valid_hex("48656c6c6f")

# Entropy analysis
utils.entropy(data)  # Shannon entropy
utils.is_high_entropy(data, threshold=7.0)

# XOR operations
utils.xor_bytes(data, key)
utils.detect_possible_xor(encrypted_data)

# Frequency analysis
utils.frequency_analysis(text)

# PEM utilities
utils.bytes_to_pem(data, label="KEY")
utils.pem_to_bytes(pem_string)
```

## Creating Custom Detectors

```python
from cipherhound.core.base import BaseDetector, DetectionMatch, DetectionConfidence
import re

class MyDetector(BaseDetector):
    name = "my_detector"
    description = "Custom pattern detector"
    
    def detect(self, data):
        text = self._normalize_input(data)
        matches = []
        
        pattern = re.compile(r"MY_PATTERN")
        for match in pattern.finditer(text):
            detection = DetectionMatch(
                pattern_name="My Pattern",
                confidence=DetectionConfidence.HIGH,
                matched_text=match.group(0),
                start_pos=match.start(),
                end_pos=match.end(),
                metadata={"type": "custom"},
            )
            matches.append(detection)
        
        return self._filter_by_confidence(matches)

# Use with engine
from cipherhound.core.engine import DetectionEngine
engine = DetectionEngine()
engine.register_detector(MyDetector())
```

## Examples

### CTF Challenge Analysis

```bash
# Analyze a suspicious string
cipherhound analyze "U2FsdGVkX1+vupppZksvRf5pq8g5XjFRIipRkwvjPBo="

# Check for encrypted data
cipherhound -c high detect file.txt
```

### Password Hash Identification

```python
from cipherhound import detect

hashes = [
    "5d41402abc4b2a76b9719d911017c592",  # MD5
    "$2a$10$N9qo8uLOickgx2ZMRZoMye",  # bcrypt
    "{SSHA}W6Fk4H+KxL3bN9mP2qR5sT8u",  # SSHA
]

for h in hashes:
    results = detect(h)
    print(f"{h[:20]}... -> {results[0].pattern_name if results else 'Unknown'}")
```

### Entropy Analysis

```python
from cipherhound.utils import entropy, is_high_entropy

# Check if data might be encrypted
data = open("suspicious.bin", "rb").read()
if is_high_entropy(data):
    print("High entropy detected - possibly encrypted")
print(f"Entropy: {entropy(data):.2f} bits/byte")
```

## Testing

```bash
# Run all tests
pytest tests/

# Run with coverage
pytest --cov=cipherhound tests/

# Run specific test file
pytest tests/test_detectors.py
```

## Project Structure

```
cipherhound/
├── __init__.py          # Package exports
├── __main__.py          # Module entry point
├── cli.py               # Command-line interface
├── utils.py             # Utility functions
├── core/
│   ├── __init__.py
│   ├── base.py          # Base classes and interfaces
│   ├── engine.py        # Detection engine
│   └── result.py        # Result classes
└── detectors/
    ├── __init__.py
    ├── cipher.py        # Cipher detection
    ├── hash.py          # Hash identification
    └── encoding.py      # Encoding detection
tests/
├── test_core.py
├── test_detectors.py
├── test_utils.py
└── test_cli.py
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## Disclaimer

CipherHound is designed for legitimate security research, penetration testing, and educational purposes. Always ensure you have proper authorization before analyzing systems or data.
