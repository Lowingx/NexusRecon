"""
nexus_recon
~~~~~~~~~~~
NexusRecon v5.0 — Automated Security Reconnaissance.

Pipeline:
  1. Subdomain Enumeration  (amass, subfinder, assetfinder, crt.sh, hackertarget)
  2. DNS Permutation        (dnsgen + dnsx)
  3. Alive Check            (httpx — otimizado, com fallback seed)
  4. Deep Crawling          (katana JS-aware + gau histórico)
  5. Directory Brute Force  (ffuf + SecLists, auto-calibration)
  6. Vulnerability Scan     (nuclei 2-pass: hosts + URLs)
  7. Subdomain Takeover     (nuclei takeover templates)
  8. Screenshots            (gowitness v2/v3 auto-detect)
  + PDF Report ultra-premium (reportlab + matplotlib)
  + Discord webhook notification
"""

__version__ = "5.0.0"
__author__  = "NexusRecon"

from .config     import NRConfig
from .core       import NexusRecon
from .exceptions import (
    ConfigError,
    NexusReconError,
    PhaseError,
    ReportError,
)

__all__ = [
    "NRConfig",
    "NexusRecon",
    "NexusReconError",
    "ConfigError",
    "PhaseError",
    "ReportError",
    "__version__",
]
