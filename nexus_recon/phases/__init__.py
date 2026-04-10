"""
nexus_recon.phases
~~~~~~~~~~~~~~~~~~
Sub-pacote com a implementação individual de cada fase do pipeline de recon.

Módulos:
  enum        Fase 1 — Subdomain Enumeration
  permutation Fase 2 — DNS Permutation + Resolução
  alive       Fase 3 — Alive Check (httpx)
  crawling    Fase 4 — Deep Crawling (katana + gau)
  dirbrute    Fase 5 — Directory Brute Force (ffuf)
  nuclei      Fase 6 — Vulnerability Scan (nuclei)
  takeover    Fase 7 — Subdomain Takeover Check
  screenshots Fase 8 — Screenshots (gowitness)
"""

from .alive       import run_alive_check
from .crawling    import run_crawling
from .dirbrute    import load_ffuf_results, run_dirbrute
from .enum        import run_enum
from .nuclei      import run_nuclei
from .permutation import run_permutation
from .screenshots import list_screenshots, run_screenshots
from .takeover    import run_takeover

__all__ = [
    "run_enum",
    "run_permutation",
    "run_alive_check",
    "run_crawling",
    "run_dirbrute",
    "run_nuclei",
    "run_takeover",
    "run_screenshots",
    "load_ffuf_results",
    "list_screenshots",
]
