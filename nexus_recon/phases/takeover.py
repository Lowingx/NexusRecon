"""
nexus_recon.phases.takeover
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Fase 7: Detecção de subdomain takeover via Nuclei.

Lógica de seleção de templates:
  1. Verifica se o diretório ~/nuclei-templates/takeovers/ existe (v2.x)
  2. Fallback para -tags takeover (compatível com Nuclei v3.x)
  3. Input: subdomains_final → subdomains_clean → subdomains_raw (fallback)
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..config import NRConfig
from ..utils import (
    count_nuclei,
    ensure_file,
    first_existing,
    is_available,
    run,
)

log = logging.getLogger("nexus_recon")


async def run_takeover(out: Path, cfg: NRConfig) -> int:
    """
    Executa o check de subdomain takeover.

    Returns:
        Número de potenciais takeovers detectados.
    """
    nuclei_bin = cfg.nuclei_bin
    if not is_available(nuclei_bin):
        log.warning("nuclei não encontrado — takeover check ignorado.")
        return 0

    input_file = first_existing(
        out / "subdomains_final.txt",
        out / "subdomains_clean.txt",
        out / "subdomains_raw.txt",
    )
    if not input_file or input_file.stat().st_size == 0:
        log.warning("Sem subdomínios para takeover check.")
        return 0

    takeover_out = out / "takeover.txt"

    # Seleciona a flag correta de templates
    templates_dir = Path.home() / "nuclei-templates" / "takeovers"
    template_flag = (
        f"-t {templates_dir}" if templates_dir.is_dir()
        else "-tags takeover"
    )

    log.info(
        "Nuclei takeover check: %d subdomínios (%s)",
        sum(1 for _ in open(input_file)),
        template_flag,
    )

    await run(
        f"{nuclei_bin}"
        f" -l {input_file}"
        f" {template_flag}"
        f" -severity critical,high,medium"
        f" -silent"
        f" -o {takeover_out}"
        f" 2>/dev/null",
        "nuclei subdomain takeover check",
        timeout_s=900,
    )

    total = count_nuclei(takeover_out)
    if total > 0:
        log.warning("Takeover detectado: %d ocorrência(s).", total)
    else:
        log.info("Takeover check: nenhuma ocorrência detectada.")
    return total
