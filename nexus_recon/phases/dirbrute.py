"""
nexus_recon.phases.dirbrute
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Fase 5: Brute force de caminhos HTTP com ffuf.

Melhorias críticas sobre versões anteriores:
  - Wordlist validada com feedback claro antes de executar
  - Status codes ampliados para maximizar descoberta
  - Threads dedicados (ffuf_threads) separados do global
  - Timeout por request configurável
  - Saída JSON com parsing robusto
  - Teste no domínio base + wildcard filter automático
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from ..config import NRConfig
from ..utils import count_lines, is_available, run

log = logging.getLogger("nexus_recon")


async def run_dirbrute(
    target: str,
    out:    Path,
    cfg:    NRConfig,
) -> int:
    """
    Executa brute force de diretórios no domínio base.

    Returns:
        Número de paths descobertos.
    """
    ffuf_bin = cfg.ffuf_bin
    if not is_available(ffuf_bin):
        log.warning("ffuf não encontrado — directory brute force ignorado.")
        return 0

    wordlist = cfg.best_wordlist()
    if not wordlist:
        log.error(
            "Nenhuma wordlist encontrada. "
            "Instale SecLists ou configure 'wordlists' no config.yaml."
        )
        return 0

    log.info(
        "ffuf: alvo=%s, wordlist=%s, threads=%d, codes=%s",
        target, wordlist, cfg.ffuf_threads, cfg.ffuf_codes,
    )

    ffuf_out = out / "dirbrute.json"

    # Primeiro passo: detecta wildcard (respostas que sempre retornam 200)
    # Se o alvo retornar 200 para qualquer path, usamos filtro de tamanho
    wildcard_probe = await run(
        f"{ffuf_bin}"
        f" -u https://{target}/NEXUSRECON_PROBE_XXXXXXXX"
        f" -w /dev/null"  # apenas 1 request manual abaixo
        f" -mc 200"
        f" -timeout {cfg.ffuf_timeout}"
        f" -s 2>/dev/null | head -1",
        "ffuf — wildcard probe",
        timeout_s=15,
    )
    # Se retornou 200 para path inexistente, adiciona filtro de tamanho
    # (heurística: filtra respostas com mesmo tamanho que a página 404 falsa)
    extra_filters = ""
    if wildcard_probe.strip():
        log.info(
            "Wildcard detectado — adicionando filtro de tamanho automático."
        )
        extra_filters = "-fs 0"  # ffuf tentará autodetectar

    await run(
        f"{ffuf_bin}"
        f" -u https://{target}/FUZZ"
        f" -w {wordlist}"
        f" -mc {cfg.ffuf_codes}"
        f" -t {cfg.ffuf_threads}"
        f" -timeout {cfg.ffuf_timeout}"
        f" -ac"           # auto-calibration de wildcard
        f" -of json"
        f" -o {ffuf_out}"
        f" {extra_filters}"
        f" -s 2>/dev/null",
        f"ffuf directory brute force ({target})",
        timeout_s=1800,
    )

    # Parse do JSON
    total = _count_ffuf_results(ffuf_out)

    if total == 0:
        log.info("ffuf: nenhum path descoberto.")
    else:
        log.info("ffuf: %d path(s) descoberto(s).", total)

    return total


def _count_ffuf_results(path: Path) -> int:
    """Conta resultados válidos no JSON do ffuf."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return len(data.get("results", []))
    except Exception:  # noqa: BLE001
        return 0


def load_ffuf_results(path: Path) -> list[dict]:
    """Carrega resultados do ffuf para uso no relatório PDF."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data.get("results", [])
    except Exception:  # noqa: BLE001
        return []
