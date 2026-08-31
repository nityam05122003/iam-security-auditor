#!/usr/bin/env python3
"""
Convenience entry point for running the auditor without installing it
(`python main.py ...`). The actual CLI logic lives in src/cli.py, which is
also what the installed `iam-audit` console script calls into (see
pyproject.toml).
"""
import sys

from src.cli import main

if __name__ == "__main__":
    sys.exit(main())
