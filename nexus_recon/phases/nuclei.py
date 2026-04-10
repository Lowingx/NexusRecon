"""
nexus_recon.phases.nuclei
~~~~~~~~~~~~~~~~~~~~~~~~~
Fase 6: Vulnerability scan com Nuclei.

Estratégia para maximizar findings:
  - Input: alive.txt (hosts validados) — mais focado que crawled.txt
  - Templates sempre atualizados antes do scan
  - Tags ampliadas: cves, misconfig, exposed-panels, default-logins, etc.
  - Retry e timeout configuráveis para redes instáveis
  - Segunda passagem com crawled.txt para cobertura de URLs específicas
  - Modo full inclui severidade 'low'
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


async def run_nuclei(
    out:  Path,
    cfg:  NRConfig,
    full: bool = False,
) -> int:
    """
    Executa o Nuclei vulnerability scan em duas passagens.

    Passagem 1: alive.txt  → cobertura de hosts/serviços
    Passagem 2: crawled.txt → cobertura de URLs específicas

    Returns:
        Número total de findings detectados.
    """
    nuclei_bin = cfg.nuclei_bin
    if not is_available(nuclei_bin):
        log.warning("nuclei não encontrado — vulnerability scan ignorado.")
        return 0

    # Atualização de templates (garante cobertura máxima)
    if cfg.nuclei_update:
        log.info("Atualizando templates do Nuclei...")
        await run(
            f"{nuclei_bin} -update-templates -silent 2>/dev/null",
            "nuclei update-templates",
            timeout_s=180,
        )

    severities = cfg.effective_severities(full)
    tags        = cfg.nuclei_tags
    threads     = min(cfg.threads, 100)
    rate        = cfg.rate_limit

    findings_p1 = out / "findings_pass1.txt"
    findings_p2 = out / "findings_pass2.txt"
    findings    = out / "findings.txt"

    # ── Passagem 1: alive.txt (hosts) ─────────────────────────────────────────
    alive = first_existing(out / "alive.txt")
    if alive and alive.stat().st_size > 0:
        log.info(
            "Nuclei scan (passagem 1 — hosts): %d alvos, sev=%s",
            sum(1 for _ in open(alive)), severities,
        )
        await run(
            f"{nuclei_bin}"
            f" -l {alive}"
            f" -tags {tags}"
            f" -severity {severities}"
            f" -c {threads}"
            f" -rate-limit {rate}"
            f" -timeout {cfg.nuclei_timeout}"
            f" -retries {cfg.nuclei_retries}"
            f" -silent"
            f" -o {findings_p1}"
            f" 2>/dev/null",
            f"nuclei scan passagem 1 (hosts, sev={severities})",
            timeout_s=7200,
        )
    else:
        log.warning("alive.txt vazio — pulando passagem 1 do Nuclei.")
        ensure_file(findings_p1)

    # ── Passagem 2: crawled.txt (URLs específicas) ────────────────────────────
    crawled = first_existing(out / "crawled.txt")
    if crawled and crawled.stat().st_size > 0:
        log.info("Nuclei scan (passagem 2 — URLs crawleadas)")
        await run(
            f"{nuclei_bin}"
            f" -l {crawled}"
            f" -tags cves,vulnerabilities,exposures,token"
            f" -severity {severities}"
            f" -c {threads}"
            f" -rate-limit {rate}"
            f" -timeout {cfg.nuclei_timeout}"
            f" -retries {cfg.nuclei_retries}"
            f" -silent"
            f" -o {findings_p2}"
            f" 2>/dev/null",
            "nuclei scan passagem 2 (URLs crawleadas)",
            timeout_s=3600,
        )
    else:
        ensure_file(findings_p2)

    # ── Merge e dedup das duas passagens ──────────────────────────────────────
    await run(
        f"cat {findings_p1} {findings_p2} 2>/dev/null"
        f" | sort -u > {findings}",
        "merge findings passagem 1 + passagem 2",
    )

    total = count_nuclei(findings)
    if total > 0:
        log.warning("Nuclei: %d finding(s) detectado(s).", total)
    else:
        log.info("Nuclei: nenhum finding detectado.")
    return total
