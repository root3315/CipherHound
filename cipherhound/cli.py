"""Command-line interface for CipherHound."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

try:
    from importlib.metadata import version
    __version__ = version("cipherhound")
except ImportError:
    __version__ = "1.0.0"

from .core.engine import DetectionEngine
from .core.base import DetectionConfidence
from .core.result import AnalysisReport


class CLIFormatter:
    """Formats output for CLI display."""
    
    COLORS = {
        "red": "\033[91m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "blue": "\033[94m",
        "magenta": "\033[95m",
        "cyan": "\033[96m",
        "reset": "\033[0m",
        "bold": "\033[1m",
    }
    
    def __init__(self, use_color: bool = True):
        self.use_color = use_color
    
    def _color(self, text: str, color: str) -> str:
        """Apply color to text if enabled."""
        if not self.use_color:
            return text
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"
    
    def format_header(self, title: str) -> str:
        """Format section header."""
        return self._color(f"\n{'='*60}\n{title}\n{'='*60}", "cyan")
    
    def format_result(self, result: Any) -> str:
        """Format a single detection result."""
        confidence_colors = {
            "CERTAIN": "green",
            "VERY_HIGH": "green",
            "HIGH": "yellow",
            "MEDIUM": "blue",
            "LOW": "magenta",
            "VERY_LOW": "red",
        }
        
        confidence = result.confidence.name
        color = confidence_colors.get(confidence, "reset")
        
        emoji = {
            "CERTAIN": "✓✓",
            "VERY_HIGH": "✓+",
            "HIGH": "✓",
            "MEDIUM": "~",
            "LOW": "?",
            "VERY_LOW": "??",
        }.get(confidence, "?")
        
        lines = [
            self._color(f"[{emoji}] {result.detector_type.upper()}: {result.pattern_name}", color),
            f"    Confidence: {confidence} ({result.confidence.score:.0%})",
        ]
        
        matched = result.match.matched_text
        if len(matched) > 60:
            matched = matched[:60] + "..."
        lines.append(f"    Match: {matched}")
        
        if result.match.metadata:
            for key, value in result.match.metadata.items():
                if key not in ("pattern_type",):
                    lines.append(f"    {key}: {value}")
        
        return "\n".join(lines)
    
    def format_summary(self, report: dict) -> str:
        """Format analysis summary."""
        lines = [
            self.format_header("ANALYSIS SUMMARY"),
            f"Input Hash: {report['input_hash']}",
            f"Input Length: {report['input_length']} characters",
            f"Total Detections: {len(report['results'])}",
        ]
        
        if report.get("summary"):
            lines.append("\nDetections by Type:")
            for det_type, count in report["summary"].items():
                lines.append(f"  - {det_type}: {count}")
        
        return "\n".join(lines)


def get_confidence_from_string(value: str) -> DetectionConfidence:
    """Convert string to DetectionConfidence enum."""
    mapping = {
        "very-low": DetectionConfidence.VERY_LOW,
        "low": DetectionConfidence.LOW,
        "medium": DetectionConfidence.MEDIUM,
        "high": DetectionConfidence.HIGH,
        "very-high": DetectionConfidence.VERY_HIGH,
        "certain": DetectionConfidence.CERTAIN,
    }
    return mapping.get(value.lower(), DetectionConfidence.LOW)


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="cipherhound",
        description="CipherHound - Cryptographic Analysis and Detection Tool",
        epilog="Examples:\n"
               "  cipherhound detect '5d41402abc4b2a76b9719d911017c592'\n"
               "  cipherhound analyze -f secrets.txt\n"
               "  cipherhound list\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"CipherHound v{__version__}",
    )
    
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress banner and non-essential output",
    )
    
    parser.add_argument(
        "-c", "--confidence",
        type=str,
        default="low",
        choices=["very-low", "low", "medium", "high", "very-high", "certain"],
        help="Minimum confidence level for results (default: low)",
    )
    
    parser.add_argument(
        "-f", "--file",
        type=str,
        help="Input file to analyze",
    )
    
    parser.add_argument(
        "-o", "--output",
        type=str,
        help="Output file for results (JSON format)",
    )
    
    parser.add_argument(
        "--detailed",
        action="store_true",
        help="Include detailed analysis and statistics",
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Detect command
    detect_parser = subparsers.add_parser(
        "detect",
        help="Detect cryptographic patterns in input",
    )
    detect_parser.add_argument(
        "input",
        nargs="?",
        help="Input string to analyze",
    )
    detect_parser.add_argument(
        "-t", "--type",
        type=str,
        choices=["cipher", "hash", "encoding", "all"],
        default="all",
        help="Detector types to use (default: all)",
    )
    
    # Analyze command
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Perform comprehensive analysis",
    )
    analyze_parser.add_argument(
        "input",
        nargs="?",
        help="Input string to analyze",
    )
    
    # List command
    list_parser = subparsers.add_parser(
        "list",
        help="List available detectors",
    )
    
    # Decode command
    decode_parser = subparsers.add_parser(
        "decode",
        help="Attempt to decode detected encodings",
    )
    decode_parser.add_argument(
        "input",
        help="Encoded string to decode",
    )
    decode_parser.add_argument(
        "--format",
        type=str,
        choices=["base64", "hex", "base32", "auto"],
        default="auto",
        help="Encoding format (default: auto-detect)",
    )
    
    return parser


def print_banner(quiet: bool = False, use_color: bool = True) -> None:
    """Print the application banner."""
    if quiet:
        return
    
    color = "\033[96m" if use_color else ""
    reset = "\033[0m" if use_color else ""
    
    banner = f"""
{color}╔═══════════════════════════════════════════════════════════╗
║                   C I P H E R H O U N D                       ║
║           Cryptographic Analysis & Detection Tool             ║
║                      v{__version__}                              ║
╚═══════════════════════════════════════════════════════════╝{reset}
"""
    print(banner)


def cmd_detect(args: argparse.Namespace, formatter: CLIFormatter) -> int:
    """Handle the detect command."""
    if not args.input and not args.file:
        print("Error: No input provided. Use positional argument or -f/--file")
        return 1
    
    input_data = args.input
    if args.file:
        try:
            input_data = Path(args.file).read_text()
        except Exception as e:
            print(f"Error reading file: {e}")
            return 1
    
    # Configure detector types
    enabled = None
    if args.type != "all":
        enabled = [args.type]
    
    engine = DetectionEngine(
        min_confidence=get_confidence_from_string(args.confidence),
        enabled_detectors=enabled,
    )
    
    results = engine.detect(input_data)
    
    if not results:
        print("No cryptographic patterns detected.")
        return 0
    
    print(formatter.format_header("DETECTION RESULTS"))
    for result in results:
        print(formatter.format_result(result))
        print()
    
    return 0


def cmd_analyze(args: argparse.Namespace, formatter: CLIFormatter) -> int:
    """Handle the analyze command."""
    if not args.input and not args.file:
        print("Error: No input provided. Use positional argument or -f/--file")
        return 1
    
    input_data = args.input
    if args.file:
        try:
            input_data = Path(args.file).read_text()
        except Exception as e:
            print(f"Error reading file: {e}")
            return 1
    
    engine = DetectionEngine(
        min_confidence=get_confidence_from_string(args.confidence),
    )
    
    report = engine.analyze(input_data, detailed=args.detailed)
    
    print(formatter.format_summary(report))
    
    if report["results"]:
        print(formatter.format_header("DETAILED RESULTS"))
        for result_data in report["results"]:
            # Convert dict back to result-like object for formatting
            class ResultProxy:
                def __init__(self, data: dict):
                    match_data = data["match"]
                    self.detector_type = data["detector_type"]
                    self.pattern_name = match_data["pattern_name"]
                    self.confidence = type(
                        "ConfidenceProxy",
                        (),
                        {
                            "name": match_data["confidence"],
                            "score": match_data["confidence_score"],
                        },
                    )()
                    self.match = type(
                        "MatchProxy",
                        (),
                        {
                            "matched_text": match_data["matched_text"],
                            "metadata": match_data["metadata"],
                        },
                    )()
            
            print(formatter.format_result(ResultProxy(result_data)))
            print()
    
    if args.output:
        try:
            Path(args.output).write_text(json.dumps(report, indent=2))
            print(f"Results saved to: {args.output}")
        except Exception as e:
            print(f"Error saving output: {e}")
            return 1
    
    return 0


def cmd_list(args: argparse.Namespace, formatter: CLIFormatter) -> int:
    """Handle the list command."""
    engine = DetectionEngine()
    detectors = engine.list_detectors()
    
    print(formatter.format_header("AVAILABLE DETECTORS"))
    for detector in detectors:
        print(f"  • {detector['name']}: {detector['description']}")
    
    print()
    print("Confidence Levels:")
    for level in DetectionConfidence:
        print(f"  • {level.name}: {level.score:.0%}")
    
    return 0


def cmd_decode(args: argparse.Namespace, formatter: CLIFormatter) -> int:
    """Handle the decode command."""
    import base64
    
    input_data = args.input
    fmt = args.format
    
    print(formatter.format_header("DECODING ATTEMPT"))
    
    if fmt == "auto":
        # Try to auto-detect
        decoders = [
            ("Base64", lambda x: base64.b64decode(x)),
            ("Base64-URL", lambda x: base64.urlsafe_b64decode(x)),
            ("Base32", lambda x: base64.b32decode(x.upper())),
            ("Hex", lambda x: bytes.fromhex(x)),
        ]
        
        for name, decoder in decoders:
            try:
                decoded = decoder(input_data)
                print(f"✓ Decoded as {name}:")
                print(f"  Raw: {decoded}")
                try:
                    print(f"  Text: {decoded.decode('utf-8')}")
                except Exception:
                    pass
                return 0
            except Exception:
                continue
        
        print("Unable to auto-detect encoding. Try specifying --format")
        return 1
    
    elif fmt == "base64":
        try:
            decoded = base64.b64decode(input_data)
            print(f"Decoded (Base64):")
            print(f"  Raw: {decoded}")
            try:
                print(f"  Text: {decoded.decode('utf-8')}")
            except Exception:
                pass
            return 0
        except Exception as e:
            print(f"Decode error: {e}")
            return 1
    
    elif fmt == "hex":
        try:
            decoded = bytes.fromhex(input_data)
            print(f"Decoded (Hex):")
            print(f"  Raw: {decoded}")
            try:
                print(f"  Text: {decoded.decode('utf-8')}")
            except Exception:
                pass
            return 0
        except Exception as e:
            print(f"Decode error: {e}")
            return 1
    
    elif fmt == "base32":
        try:
            decoded = base64.b32decode(input_data.upper())
            print(f"Decoded (Base32):")
            print(f"  Raw: {decoded}")
            try:
                print(f"  Text: {decoded.decode('utf-8')}")
            except Exception:
                pass
            return 0
        except Exception as e:
            print(f"Decode error: {e}")
            return 1
    
    return 1


def main(argv: list[str] | None = None) -> int:
    """Main entry point for CLI."""
    parser = create_parser()
    args = parser.parse_args(argv)
    
    use_color = not args.no_color and sys.stdout.isatty()
    formatter = CLIFormatter(use_color=use_color)
    
    print_banner(quiet=args.quiet, use_color=use_color)
    
    if not args.command:
        parser.print_help()
        return 0
    
    commands = {
        "detect": cmd_detect,
        "analyze": cmd_analyze,
        "list": cmd_list,
        "decode": cmd_decode,
    }
    
    handler = commands.get(args.command)
    if handler:
        return handler(args, formatter)
    
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
