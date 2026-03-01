"""Entry point for running CipherHound as a module."""

import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
