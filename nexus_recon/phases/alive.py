"""
nexus_recon.phases.alive
~~~~~~~~~~~~~~~~~~~~~~~~
Fase 3: Verificação de hosts ativos com httpx.

Estratégia:
  1. Combina seed de URLs do domínio principal + lista de subdomínios
  2. Executa httpx com flags otimizadas para velocidade e cobertura
  3. Extrai apenas as URLs limpas do output (remove metadados httpx)
  4. Garante que domínio principal e variantes estejam sempre presentes
  5. Dedup final rigoroso
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..config import NRConfig
from ..utils import (
    count_lines,
    ensure_file,
    first_existing,
    is_available,
    read_lines,
    run,
    run_if_available,
    write_unique_lines,
)

log = logging.getLogger("nexus_recon")

# Prefixos do domínio base adicionados como garantia mínima de cobertura
_PREFIXES = (
    "", "www.", "api.", "mail.",
    "dev.", "admin.", "app.", "portal.",
    "staging.", "test.", "beta.", "cdn.",
)


async def run_alive_check(
    target: str,
    out:    Path,
    cfg:    NRConfig,
) -> int:
    """
    Executa a verificação de hosts ativos.

    Returns:
        Número de hosts confirmados como ativos.
    """
    alive = out / "alive.txt"

    # ── Seed de URLs do domínio principal ─────────────────────────────────────
    seed: list[str] = []
    for prefix in _PREFIXES:
        seed.append(f"https://{prefix}{target}")
        seed.append(f"http://{prefix}{target}")

    # ── Combina seed + subdomínios enumerados ─────────────────────────────────
    domain_list = first_existing(
        out / "subdomains_final.txt",
        out / "subdomains_clean.txt",
        out / "subdomains_raw.txt",
    )

    all_hosts = list(seed)
    if domain_list:
        for sub in read_lines(domain_list):
            all_hosts.append(f"https://{sub}")
            all_hosts.append(f"http://{sub}")

    combined = out / "httpx_input.txt"
    write_unique_lines(combined, all_hosts)

    log.info(
        "HTTPX alive check: %d hosts de entrada (timeout=%ds, threads=%d)",
        count_lines(combined), cfg.httpx_timeout, cfg.httpx_threads,
    )

    if is_available("httpx"):
        await run(
            f"httpx"
            f" -l {combined}"
            f" -timeout {cfg.httpx_timeout}"
            f" -threads {cfg.httpx_threads}"
            f" -silent"
            f" -follow-redirects"
            f" -random-agent"
            f" -status-code"
            f" -title"
            f" -tech-detect"
            f" -no-color"
            f" -o {out}/alive_raw.txt"
            f" 2>/dev/null",
            f"httpx alive check ({count_lines(combined)} hosts)",
            timeout_s=1200,
        )
    else:
        log.warning("httpx não encontrado — usando apenas seed de domínios principais.")
        ensure_file(out / "alive_raw.txt")

    # ── Extrai URLs limpas (httpx adiciona metadados após espaço) ─────────────
    raw_lines = read_lines(out / "alive_raw.txt")
    clean_urls: list[str] = []
    for line in raw_lines:
        url = line.split()[0] if line.split() else line
        if url.startswith(("http://", "https://")):
            clean_urls.append(url)

    # Garante que os seeds estão presentes
    clean_urls.extend(seed)
    write_unique_lines(alive, clean_urls)

    total = count_lines(alive)
    log.info("Hosts ativos confirmados: %d", total)
    return total
