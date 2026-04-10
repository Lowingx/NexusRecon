"""
nexus_recon.phases.permutation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Fase 2: Geração de permutações DNS com dnsgen + resolução massiva via dnsx.

Em modo fast ou com dns_permutation=false, copia subdomains_clean
diretamente para subdomains_final sem gerar permutações.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..config import NRConfig
from ..utils import (
    count_lines,
    ensure_file,
    first_existing,
    run,
    run_if_available,
    write_unique_lines,
    read_lines,
)

log = logging.getLogger("nexus_recon")


async def run_permutation(
    out:  Path,
    cfg:  NRConfig,
    fast: bool = False,
) -> int:
    """
    Executa a fase de permutação DNS.

    Returns:
        Número de subdomínios no arquivo final (subdomains_final.txt).
    """
    final = out / "subdomains_final.txt"

    if fast or not cfg.dns_permutation:
        src = first_existing(
            out / "subdomains_clean.txt",
            out / "subdomains_raw.txt",
        )
        if src:
            await run(
                f"cp {src} {final}",
                "cópia direta (permutação desativada)",
            )
        else:
            ensure_file(final)
        total = count_lines(final)
        log.info("Permutação DNS ignorada. Subdomínios: %d", total)
        return total

    # ── Input para o dnsgen ───────────────────────────────────────────────────
    src = first_existing(
        out / "subdomains_clean.txt",
        out / "subdomains_raw.txt",
    )
    if not src:
        log.warning("Sem arquivo de entrada para dnsgen.")
        ensure_file(final)
        return 0

    # ── dnsgen: geração de permutações ───────────────────────────────────────
    await run_if_available(
        "dnsgen",
        f"dnsgen {src} > {out}/permuted_raw.txt 2>/dev/null",
        "dnsgen — geração de permutações de subdomínios",
        timeout_s=300,
    )

    # ── Merge originais + permutados ──────────────────────────────────────────
    await run(
        f"cat {src} {out}/permuted_raw.txt 2>/dev/null"
        f" | sort -u > {out}/permuted_all.txt",
        "merge originais + permutados",
    )

    # ── Resolução massiva via dnsx ────────────────────────────────────────────
    await run_if_available(
        "dnsx",
        f"dnsx -l {out}/permuted_all.txt"
        f" -silent -a"
        f" -o {out}/subdomains_final_raw.txt 2>/dev/null",
        "dnsx — resolução massiva das permutações",
        timeout_s=900,
    )

    # Extrai hostnames (dnsx adiciona " [IP]" ao final com -resp)
    resolved = out / "subdomains_final_raw.txt"
    if resolved.exists() and count_lines(resolved) > 0:
        lines = read_lines(resolved)
        hostnames = [ln.split()[0] for ln in lines]
        write_unique_lines(final, hostnames)
    else:
        # Fallback: usa merge sem resolução
        await run(
            f"cp {out}/permuted_all.txt {final}",
            "fallback: subdomains_final <- permuted_all (sem resolução dnsx)",
        )

    total = count_lines(final)
    log.info("Subdomínios pós-permutação + resolução: %d", total)
    return total
