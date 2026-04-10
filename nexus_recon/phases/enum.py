"""
nexus_recon.phases.enum
~~~~~~~~~~~~~~~~~~~~~~~
Fase 1: Enumeração de subdomínios via fontes passivas e ativas em paralelo.

Fontes:
  - amass      (passive enum)
  - subfinder  (all sources)
  - assetfinder
  - crt.sh     (Certificate Transparency, via HTTP)
  - HackerTarget (API pública, sem auth)
  - chaos      (ProjectDiscovery, requer chave)

Pós-processamento:
  - Merge + dedup de todas as fontes
  - Filtragem de subdomínios válidos (pertencentes ao target)
  - Resolução ativa via dnsx (descarta os que não resolvem DNS)
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import aiohttp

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


async def run_enum(
    target: str,
    out:    Path,
    cfg:    NRConfig,
    fast:   bool = False,
) -> int:
    """
    Executa a fase de enumeração de subdomínios.

    Returns:
        Número de subdomínios únicos após resolução ativa.
    """
    amass_min = cfg.amass_timeout_for(fast)

    # ── Fontes paralelas ──────────────────────────────────────────────────────
    tasks = [
        run_if_available(
            "amass",
            f"amass enum -passive -d {target} -timeout {amass_min}"
            f" -o {out}/amass.txt 2>/dev/null",
            f"amass passive (timeout {amass_min}min)",
            timeout_s=amass_min * 60 + 60,
        ),
        run_if_available(
            "subfinder",
            f"subfinder -d {target} -all -silent -o {out}/subfinder.txt 2>/dev/null",
            "subfinder (todas as fontes)",
        ),
        run_if_available(
            "assetfinder",
            f"assetfinder --subs-only {target} > {out}/assetfinder.txt 2>/dev/null",
            "assetfinder",
        ),
        _fetch_crtsh(target, out / "crtsh.txt"),
        _fetch_hackertarget(target, out / "hackertarget.txt"),
    ]

    if cfg.has_chaos and is_available("chaos"):
        tasks.append(run(
            f"chaos -d {target} -key {cfg.chaos_api_key}"
            f" -silent -o {out}/chaos.txt 2>/dev/null",
            "chaos (ProjectDiscovery)",
        ))

    await asyncio.gather(*tasks, return_exceptions=True)

    # ── Merge + dedup ─────────────────────────────────────────────────────────
    source_files = " ".join(
        str(out / f) for f in (
            "amass.txt", "subfinder.txt", "assetfinder.txt",
            "crtsh.txt", "hackertarget.txt", "chaos.txt",
        )
    )
    escaped = target.replace(".", "\\.")
    await run(
        f"cat {source_files} 2>/dev/null"
        f" | grep -iE '^[a-z0-9._-]+\\.{escaped}$'"
        f" | sort -u > {out}/subdomains_raw.txt",
        "merge e dedup de subdomínios",
    )

    # Garante que o próprio domínio base está na lista
    raw = out / "subdomains_raw.txt"
    existing = set(read_lines(raw))
    existing.add(target)
    write_unique_lines(raw, list(existing))

    # ── Resolução ativa via dnsx ──────────────────────────────────────────────
    await run_if_available(
        "dnsx",
        f"dnsx -l {out}/subdomains_raw.txt"
        f" -silent -a -resp"
        f" -o {out}/subdomains_clean.txt 2>/dev/null",
        "dnsx — resolução ativa (filtra inexistentes)",
        timeout_s=600,
    )

    # Fallback: usa raw se dnsx não disponível
    clean = out / "subdomains_clean.txt"
    if not clean.exists() or count_lines(clean) == 0:
        await run(
            f"cp {out}/subdomains_raw.txt {out}/subdomains_clean.txt",
            "fallback: subdomains_clean <- subdomains_raw",
        )
        # Remove linhas com IPs (formato dnsx: "sub.target.com [1.2.3.4]")
        # Se usando raw, já está limpo (somente nomes)

    # Extrai somente os hostnames (dnsx adiciona " [IP]" ao final)
    lines = read_lines(out / "subdomains_clean.txt")
    hostnames = [ln.split()[0] for ln in lines if ln.strip()]
    write_unique_lines(out / "subdomains_clean.txt", hostnames)

    total = count_lines(out / "subdomains_clean.txt")
    log.info("Subdomínios únicos (pós-resolução): %d", total)
    return total


# ── HTTP fetchers ─────────────────────────────────────────────────────────────

async def _fetch_crtsh(target: str, out_file: Path) -> None:
    """Busca subdomínios via crt.sh JSON API (Certificate Transparency)."""
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30)
        ) as sess:
            async with sess.get(
                f"https://crt.sh/?q=%.{target}&output=json", ssl=True
            ) as resp:
                if resp.status != 200:
                    ensure_file(out_file)
                    return
                data = await resp.json(content_type=None)

        subs: set[str] = set()
        for entry in data:
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lstrip("*.")
                if name.endswith(f".{target}") or name == target:
                    subs.add(name.lower())

        write_unique_lines(out_file, list(subs))
        log.info("crt.sh: %d subdomínios", len(subs))

    except Exception:  # noqa: BLE001
        ensure_file(out_file)


async def _fetch_hackertarget(target: str, out_file: Path) -> None:
    """Busca subdomínios via HackerTarget (API gratuita, sem autenticação)."""
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=20)
        ) as sess:
            async with sess.get(
                f"https://api.hackertarget.com/hostsearch/?q={target}"
            ) as resp:
                if resp.status != 200:
                    ensure_file(out_file)
                    return
                text = await resp.text()

        subs = {
            ln.split(",")[0].strip().lower()
            for ln in text.splitlines()
            if "," in ln
        }
        subs = {
            s for s in subs
            if s.endswith(f".{target}") or s == target
        }
        write_unique_lines(out_file, list(subs))
        log.info("HackerTarget: %d subdomínios", len(subs))

    except Exception:  # noqa: BLE001
        ensure_file(out_file)
