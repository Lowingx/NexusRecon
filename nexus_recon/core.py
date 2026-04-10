"""
nexus_recon.core
~~~~~~~~~~~~~~~~
Classe NexusRecon: orquestra as 8 fases do pipeline, agrega resultados,
gera o relatório PDF e notifica via Discord.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from pathlib import Path

import aiohttp

from .config import NRConfig
from .exceptions import ReportError
from .phases import (
    list_screenshots,
    load_ffuf_results,
    run_alive_check,
    run_crawling,
    run_dirbrute,
    run_enum,
    run_nuclei,
    run_permutation,
    run_screenshots,
    run_takeover,
)
from .report import PDFReport
from .utils import REQUIRED_TOOLS, check_tools

log = logging.getLogger("nexus_recon")

# ── Rich UI (opcional) ────────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.panel   import Panel
    from rich.table   import Table
    from rich.text    import Text
    _con = Console()
    HAS_RICH = True
except ImportError:
    _con = None  # type: ignore[assignment]
    HAS_RICH = False


def _print(msg: str) -> None:
    if HAS_RICH:
        _con.print(msg)
    else:
        import re
        print(re.sub(r"\[.*?\]", "", msg))


def _rule(title: str) -> None:
    if HAS_RICH:
        _con.rule(f"[bold]{title}[/]")
    else:
        print(f"\n{'─' * 72}\n  {title}\n{'─' * 72}")


def _print_results(results: dict, target: str, out_dir: Path) -> None:
    if not HAS_RICH:
        print(f"\n{'═' * 55}\n  NexusRecon v5.0 — {target}\n{'═' * 55}")
        for k, v in results.items():
            print(f"  {k:<30} {v}")
        print(f"\n  Output: {out_dir}")
        return

    tbl = Table(
        title=f"[bold]NexusRecon v5.0 — {target.upper()}[/]",
        border_style="cyan",
        header_style="bold white on color(234)",
        show_lines=True, min_width=55,
    )
    tbl.add_column("Fase / Métrica", style="cyan", no_wrap=True, min_width=30)
    tbl.add_column("Resultado", style="bold", justify="right", min_width=12)
    rows = [
        ("Subdomínios descobertos",  str(results["subdomains"])),
        ("Subdomínios permutados",   str(results["permuted"])),
        ("Hosts ativos",             str(results["alive"])),
        ("URLs coletadas",           str(results["urls"])),
        ("Paths (directory brute)",  str(results["dirbrute"])),
        ("Findings (Nuclei)",
         f"[red]{results['findings']}[/]" if results["findings"] else "0"),
        ("Subdomain takeovers",
         f"[yellow]{results['takeovers']}[/]" if results["takeovers"] else "0"),
        ("Screenshots",              str(results["screenshots"])),
        ("Duração total",            f"{results['duration_s']}s"),
    ]
    for label, value in rows:
        tbl.add_row(label, value)
    _con.print()
    _con.print(tbl)
    _con.print(f"[bold green]Output: {out_dir}[/]")


# ── Classe principal ──────────────────────────────────────────────────────────

class NexusRecon:
    """
    Orquestrador do pipeline de reconhecimento automatizado.

    Uso:
        cfg    = NRConfig("config.yaml")
        engine = NexusRecon(cfg)
        await engine.run("example.com", mode="normal")
    """

    def __init__(self, cfg: NRConfig) -> None:
        self.cfg = cfg

    def _blank(self) -> dict:
        return {
            "subdomains":  0,
            "permuted":    0,
            "alive":       0,
            "urls":        0,
            "dirbrute":    0,
            "findings":    0,
            "takeovers":   0,
            "screenshots": 0,
            "duration_s":  0,
            "mode":        "normal",
            "threads":     self.cfg.threads,
            "rate_limit":  self.cfg.rate_limit,
        }

    async def run(self, target: str, mode: str = "normal") -> dict:
        """
        Executa o pipeline completo.

        Args:
            target: Domínio alvo (ex: "example.com").
            mode:   "fast" | "normal" | "full".

        Returns:
            Dicionário com métricas agregadas.
        """
        target = target.strip().lower().rstrip("/")
        fast   = mode == "fast"
        full   = mode == "full"

        results = self._blank()
        results["mode"] = mode

        # Diretório de saída com timestamp
        date_str = datetime.now().strftime("%Y-%m-%d_%H%M")
        out_dir  = Path(self.cfg.output_base) / target / date_str
        out_dir.mkdir(parents=True, exist_ok=True)

        self._banner(target, mode, out_dir)
        self._warn_missing()

        t0 = time.time()

        _rule("Fase 1 — Subdomain Enumeration")
        results["subdomains"] = await run_enum(target, out_dir, self.cfg, fast)

        _rule("Fase 2 — DNS Permutation")
        results["permuted"] = await run_permutation(out_dir, self.cfg, fast)

        _rule("Fase 3 — Alive Check")
        results["alive"] = await run_alive_check(target, out_dir, self.cfg)

        _rule("Fase 4 — Deep Crawling")
        results["urls"] = await run_crawling(target, out_dir, self.cfg, fast)

        if self.cfg.directory_brute and not fast:
            _rule("Fase 5 — Directory Brute Force")
            results["dirbrute"] = await run_dirbrute(target, out_dir, self.cfg)

        _rule("Fase 6 — Nuclei Vulnerability Scan")
        results["findings"] = await run_nuclei(out_dir, self.cfg, full)

        if self.cfg.takeover_check:
            _rule("Fase 7 — Subdomain Takeover Check")
            results["takeovers"] = await run_takeover(out_dir, self.cfg)

        if self.cfg.screenshots:
            _rule("Fase 8 — Screenshots")
            results["screenshots"] = await run_screenshots(out_dir, self.cfg)

        results["duration_s"] = int(time.time() - t0)
        _print_results(results, target, out_dir)

        pdf_path = await self._generate_pdf(target, out_dir, results)
        await self._notify_discord(target, results, pdf_path)

        return results

    # ── Auxiliares ────────────────────────────────────────────────────────────

    def _banner(self, target: str, mode: str, out_dir: Path) -> None:
        if HAS_RICH:
            _con.print(Panel(
                Text.assemble(
                    ("NEXUSRECON v5.0\n", "bold cyan"),
                    ("Alvo   : ", "white"), (f"{target}\n", "bold white"),
                    ("Modo   : ", "white"), (f"{mode.upper()}\n", "bold yellow"),
                    ("Output : ", "white"), (str(out_dir), "green"),
                ),
                title="[bold cyan]Recon Iniciado[/]",
                border_style="cyan",
                expand=False,
            ))
        else:
            print(f"\nNEXUSRECON v5.0\n"
                  f"  Alvo  : {target}\n"
                  f"  Modo  : {mode.upper()}\n"
                  f"  Output: {out_dir}\n")

    def _warn_missing(self) -> None:
        _, missing = check_tools(REQUIRED_TOOLS)
        if missing:
            log.warning(
                "Ferramentas ausentes (cobertura reduzida): %s",
                ", ".join(missing),
            )

    async def _generate_pdf(
        self, target: str, out_dir: Path, results: dict,
    ) -> Path | None:
        _rule("Gerando Relatório PDF")
        try:
            ss_paths = list_screenshots(out_dir)
            report   = PDFReport(out_dir, target, results, ss_paths)
            return report.generate()
        except ReportError as exc:
            log.warning("PDF não gerado: %s", exc)
            return None
        except Exception as exc:  # noqa: BLE001
            log.error("Falha ao gerar PDF: %s", exc)
            return None

    async def _notify_discord(
        self, target: str, results: dict, pdf_path: Path | None,
    ) -> None:
        if not self.cfg.has_discord:
            return
        has_issues = results["findings"] > 0 or results["takeovers"] > 0
        embed = {
            "title": f"Recon concluído — {target}",
            "color": 0xFF2D55 if has_issues else 0x32D74B,
            "description": (
                f"Modo: **{results['mode'].upper()}** "
                f"| Duração: **{results['duration_s']}s**"
            ),
            "fields": [
                {"name": "Subdomínios", "value": str(results["subdomains"]), "inline": True},
                {"name": "Alive",       "value": str(results["alive"]),      "inline": True},
                {"name": "URLs",        "value": str(results["urls"]),       "inline": True},
                {"name": "Findings",    "value": str(results["findings"]),   "inline": True},
                {"name": "Takeovers",   "value": str(results["takeovers"]),  "inline": True},
                {"name": "Screenshots", "value": str(results["screenshots"]),"inline": True},
            ],
            "footer": {"text": "NexusRecon v5.0"},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        try:
            async with aiohttp.ClientSession() as sess:
                async with sess.post(
                    self.cfg.discord_webhook,
                    json={"embeds": [embed]},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 204:
                        log.info("Discord notificado.")
                    else:
                        log.warning("Discord retornou HTTP %d.", resp.status)
        except Exception as exc:  # noqa: BLE001
            log.error("Falha ao notificar Discord: %s", exc)
