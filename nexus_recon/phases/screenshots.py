"""
nexus_recon.phases.screenshots
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Fase 8: Screenshots dos hosts ativos com gowitness.

Detecção automática de versão (v2.x / v3.x) para usar a sintaxe correta:
  - v3.x: gowitness scan file -f <file> --screenshot-path <dir>
  - v2.x: gowitness file -f <file> --screenshot-path <dir>

Coleta caminhos dos PNGs gerados para uso no relatório PDF.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ..config import NRConfig
from ..utils import count_lines, ensure_file, is_available, run

log = logging.getLogger("nexus_recon")


async def run_screenshots(out: Path, cfg: NRConfig) -> int:
    """
    Gera screenshots dos hosts ativos.

    Returns:
        Número de screenshots gerados (.png).
    """
    gowitness_bin = cfg.gowitness_bin
    if not is_available(gowitness_bin):
        log.warning(
            "'%s' não encontrado — screenshots ignorados.", gowitness_bin
        )
        return 0

    alive = out / "alive.txt"
    if not alive.exists() or count_lines(alive) == 0:
        log.warning("alive.txt vazio — sem hosts para screenshot.")
        return 0

    ss_dir = out / "screenshots"
    ss_dir.mkdir(mode=0o755, parents=True, exist_ok=True)

    # Detecta versão do gowitness para usar a sintaxe correta
    version_out = await run(
        f"{gowitness_bin} version 2>&1 || {gowitness_bin} --version 2>&1",
        "gowitness — detecção de versão",
        timeout_s=10,
    )
    is_v3 = "3." in version_out or "v3" in version_out.lower()
    log.debug("gowitness versão detectada: %s", "v3.x" if is_v3 else "v2.x")

    if is_v3:
        cmd = (
            f"{gowitness_bin} scan file"
            f" -f {alive}"
            f" --screenshot-path {ss_dir}"
            f" --timeout {cfg.gowitness_timeout}"
            f" --threads {cfg.gowitness_threads}"
            f" 2>/dev/null"
        )
    else:
        cmd = (
            f"{gowitness_bin} file"
            f" -f {alive}"
            f" --screenshot-path {ss_dir}"
            f" --timeout {cfg.gowitness_timeout}"
            f" 2>/dev/null"
        )

    await run(cmd, "gowitness screenshots", timeout_s=900)

    pngs  = list(ss_dir.glob("*.png"))
    total = len(pngs)
    log.info("Screenshots gerados: %d", total)
    return total


def list_screenshots(out: Path) -> list[Path]:
    """Retorna lista de paths de screenshots, ordenados por nome."""
    ss_dir = out / "screenshots"
    if not ss_dir.exists():
        return []
    return sorted(ss_dir.glob("*.png"))
