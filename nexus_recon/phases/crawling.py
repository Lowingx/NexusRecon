"""
nexus_recon.phases.crawling
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Fase 4: Coleta de URLs via Katana (crawl ativo JS-aware) e GAU (histórico).

Merge inteligente: katana + gau + alive → crawled.txt (deduplicado).
Filtragem de URLs inválidas ou com esquema não-HTTP.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from ..config import NRConfig
from ..utils import (
    count_lines,
    ensure_file,
    is_available,
    run,
)

log = logging.getLogger("nexus_recon")


async def run_crawling(
    target: str,
    out:    Path,
    cfg:    NRConfig,
    fast:   bool = False,
) -> int:
    """
    Executa o crawling profundo e coleta de URLs históricas.

    Returns:
        Número de URLs únicas coletadas.
    """
    depth = cfg.katana_depth_for(fast)
    alive = out / "alive.txt"

    tasks = []

    # ── Katana: crawl ativo com suporte a JavaScript ───────────────────────────
    if is_available("katana") and alive.exists() and count_lines(alive) > 0:
        tasks.append(run(
            f"katana"
            f" -list {alive}"
            f" -d {depth}"
            f" -jc"
            f" -js-crawl"
            f" -aff"
            f" -silent"
            f" -c {min(cfg.threads, 50)}"
            f" -o {out}/crawled_katana.txt"
            f" 2>/dev/null",
            f"katana deep crawl (depth={depth})",
            timeout_s=1800,
        ))
    else:
        log.warning(
            "katana não disponível ou alive.txt vazio — crawl JS ignorado."
        )

    # ── GAU: URLs históricas (Wayback Machine, OTX, URLScan, etc.) ────────────
    gau_bin = cfg.gau_bin
    if is_available(gau_bin):
        tasks.append(run(
            f"{gau_bin} {target}"
            f" --subs"
            f" --o {out}/gau.txt"
            f" 2>/dev/null",
            "gau — URLs históricas (Wayback + OTX + URLScan)",
            timeout_s=300,
        ))
    else:
        log.warning("'%s' não encontrado — URLs históricas ignoradas.", gau_bin)

    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)

    # ── Merge final: katana + gau + alive ─────────────────────────────────────
    await run(
        f"cat"
        f" {out}/crawled_katana.txt"
        f" {out}/gau.txt"
        f" {alive}"
        f" 2>/dev/null"
        f" | grep -E '^https?://'"
        f" | sort -u > {out}/crawled.txt",
        "merge final de URLs (katana + gau + alive)",
    )

    total = count_lines(out / "crawled.txt")
    log.info("Total de URLs coletadas: %d", total)
    return total
