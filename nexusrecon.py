#!/usr/bin/env python3
"""
nexusrecon.py — Entry point do NexusRecon v5.0.

Uso:
    python nexusrecon.py example.com
    python nexusrecon.py example.com --fast
    python nexusrecon.py example.com --full
    python nexusrecon.py --check-tools
"""
import sys
from nexus_recon.cli import main

if __name__ == "__main__":
    sys.exit(main())
