"""
nexus_recon.cli
~~~~~~~~~~~~~~~
Interface de linha de comando do NexusRecon v5.0.

Comandos:
    nexusrecon <target> [--fast | --full] [--config PATH] [--log-level LEVEL]
    nexusrecon --check-tools
    python -m nexus_recon <target>
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import re
import signal
import sys

from .config     import NRConfig
from .core       import NexusRecon
from .exceptions import ConfigError, NexusReconError
from .utils      import OPTIONAL_TOOLS, REQUIRED_TOOLS, check_tools, is_available

# ── Rich (opcional) ───────────────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.logging import RichHandler
    from rich.table   import Table
    _con = Console()
    HAS_RICH = True
except ImportError:
    _con = None  # type: ignore[assignment]
    HAS_RICH = False


# ── Logging ───────────────────────────────────────────────────────────────────

def setup_logging(level: str) -> None:
    numeric = getattr(logging, level.upper(), logging.INFO)
    if HAS_RICH:
        logging.basicConfig(
            level=numeric, format="%(message)s",
            handlers=[RichHandler(
                console=_con, markup=True,
                show_path=False, rich_tracebacks=True,
            )],
        )
    else:
        logging.basicConfig(
            level=numeric,
            format="%(asctime)s  %(levelname)-8s  %(message)s",
            datefmt="%H:%M:%S",
        )


# ── --check-tools ─────────────────────────────────────────────────────────────

def cmd_check_tools() -> int:
    present, missing = check_tools(REQUIRED_TOOLS)
    _, opt_missing   = check_tools(OPTIONAL_TOOLS)

    if HAS_RICH:
        tbl = Table(
            title="[bold]NexusRecon v5.0 — Verificação de Ferramentas[/]",
            border_style="cyan", header_style="bold white", show_lines=True,
        )
        tbl.add_column("Ferramenta", style="cyan",  min_width=18)
        tbl.add_column("Tipo",       style="white", min_width=12)
        tbl.add_column("Status",     min_width=16)
        for t in REQUIRED_TOOLS:
            status = (
                "[bold green]Instalado[/]" if t in present
                else "[bold red]Ausente[/]"
            )
            tbl.add_row(t, "Requerida", status)
        for t in OPTIONAL_TOOLS:
            status = (
                "[bold green]Instalado[/]" if t not in opt_missing
                else "[dim]Opcional — ausente[/]"
            )
            tbl.add_row(t, "Opcional", status)
        _con.print(tbl)
        if missing:
            _con.print(
                f"\n[yellow]{len(missing)} ferramenta(s) ausente(s). "
                "O recon prosseguirá com cobertura reduzida.[/]"
            )
        else:
            _con.print("\n[bold green]Todas as ferramentas requeridas estão instaladas.[/]")
    else:
        print("\nNexusRecon v5.0 — Verificação de Ferramentas\n")
        for t in REQUIRED_TOOLS:
            print(f"  {'OK' if t in present else 'AUSENTE':<10} {t}")
        for t in OPTIONAL_TOOLS:
            print(f"  {'OK' if t not in opt_missing else 'OPCIONAL':<10} {t}")

    return 1 if missing else 0


# ── Pipeline runner ───────────────────────────────────────────────────────────

async def _run(target: str, mode: str, config_path: str) -> int:
    try:
        cfg    = NRConfig(config_path)
        engine = NexusRecon(cfg)

        def _on_sigint(sig, frame):  # noqa: ANN001
            if HAS_RICH:
                _con.print("\n[bold red]Recon interrompido pelo usuário.[/]")
            else:
                print("\nRecon interrompido.")
            sys.exit(0)

        signal.signal(signal.SIGINT, _on_sigint)
        await engine.run(target, mode=mode)
        return 0

    except ConfigError as exc:
        logging.getLogger("nexus_recon").error("Erro de configuração: %s", exc)
        return 2
    except NexusReconError as exc:
        logging.getLogger("nexus_recon").error("%s", exc)
        return 1
    except Exception as exc:  # noqa: BLE001
        logging.getLogger("nexus_recon").exception("Erro inesperado: %s", exc)
        return 1


# ── Parser ────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nexusrecon",
        description="NexusRecon v5.0 — Automated Security Reconnaissance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos:
  nexusrecon example.com
  nexusrecon example.com --fast
  nexusrecon example.com --full --config /path/to/config.yaml
  nexusrecon --check-tools
  nexusrecon example.com --log-level DEBUG
""",
    )
    p.add_argument(
        "--check-tools", action="store_true", default=False,
        help="Verifica ferramentas instaladas e encerra.",
    )
    p.add_argument(
        "target", nargs="?", default=None,
        help="Domínio alvo (ex: example.com).",
    )
    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--fast", action="store_true", default=False,
        help="Modo rápido: amass reduzido, sem permutação, sem directory brute.",
    )
    mode.add_argument(
        "--full", action="store_true", default=False,
        help="Modo completo: Nuclei com severidades critical → low.",
    )
    p.add_argument(
        "--config", default="config.yaml", metavar="PATH",
        help="Caminho para config.yaml (padrão: ./config.yaml).",
    )
    p.add_argument(
        "--log-level", default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        metavar="LEVEL",
        help="Nível de log (padrão: INFO).",
    )
    return p


# ── Entry point ───────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args   = parser.parse_args(argv)

    setup_logging(args.log_level)

    if args.check_tools:
        return cmd_check_tools()

    if not args.target:
        parser.error(
            "Forneça um domínio alvo (ex: nexusrecon example.com) "
            "ou use --check-tools."
        )

    mode = "fast" if args.fast else ("full" if args.full else "normal")
    return asyncio.run(_run(args.target, mode, args.config))


if __name__ == "__main__":
    sys.exit(main())
