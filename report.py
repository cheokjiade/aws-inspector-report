#!/usr/bin/env python3
"""AWS Inspector v2 ECR vulnerability report generator."""

import sys

from inspector_report.cli import main

if __name__ == "__main__":
    sys.exit(main())
