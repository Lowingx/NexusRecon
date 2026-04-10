"""
nexus_recon.utils
~~~~~~~~~~~~~~~~~
Utilitários centrais: execução assíncrona de comandos externos,
funções de I/O, parsing de saídas do Nuclei e verificação de ferramentas.
"""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
from pathlib import Path
from typing import Any

from .exceptions import CommandTimeoutError

log = logging.getLogger("nexus_recon")

# ── Ferramentas ───────────────────────────────────────────────────────────────

REQUIRED_TOOLS: list[str] = [
    "amass", "subfinder", "assetfinder",
    "dnsx", "dnsgen",
    "httpx",
    "katana", "gau",
    "ffuf",
    "nuclei",
    "gowitness",
]

OPTIONAL_TOOLS: list[str] = ["chaos", "naabu", "trufflehog"]


def is_available(tool: str) -> bool:
    """Retorna True se o binário está acessível via PATH."""
    return shutil.which(tool) is not None


def check_tools(
    tools: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """
    Verifica disponibilidade de ferramentas.

    Returns:
        (presentes, ausentes)
    """
    target  = tools if tools is not None else REQUIRED_TOOLS
    present = [t for t in target if is_available(t)]
    missing = [t for t in target if t not in present]
    return present, missing


# ── I/O ──────────────────────────────────────────────────────────────────────

def count_lines(path: str | Path) -> int:
    """Conta linhas não-vazias. Retorna 0 se o arquivo não existir."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return sum(1 for ln in fh if ln.strip())
    except OSError:
        return 0


def read_lines(path: str | Path) -> list[str]:
    """Lê todas as linhas não-vazias de um arquivo."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []


def write_unique_lines(path: str | Path, lines: list[str]) -> int:
    """
    Escreve linhas únicas e ordenadas em um arquivo.

    Returns:
        Número de linhas escritas.
    """
    unique = sorted({ln.strip() for ln in lines if ln.strip()})
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(unique) + ("\n" if unique else ""))
    return len(unique)


def append_unique_lines(path: str | Path, lines: list[str]) -> None:
    """Adiciona linhas únicas a um arquivo existente (não duplica)."""
    existing = set(read_lines(path))
    new_lines = [ln for ln in lines if ln.strip() and ln.strip() not in existing]
    if new_lines:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(new_lines) + "\n")


def first_existing(*paths: str | Path) -> Path | None:
    """
    Retorna o primeiro Path que existe e tem conteúdo não-vazio.
    Implementa o padrão de fallback robusto de arquivos intermediários.
    """
    for p in paths:
        pp = Path(p)
        if pp.exists() and count_lines(pp) > 0:
            return pp
    return None


def ensure_file(path: str | Path) -> Path:
    """Garante que o arquivo existe; cria vazio se necessário."""
    p = Path(path)
    p.touch(exist_ok=True)
    return p


def dedup_file(path: str | Path) -> int:
    """
    Remove duplicatas de um arquivo in-place.

    Returns:
        Número de linhas únicas após dedup.
    """
    lines = read_lines(path)
    return write_unique_lines(path, lines)


# ── Execução de comandos ──────────────────────────────────────────────────────

async def run(
    cmd:         str,
    description: str,
    timeout_s:   int  = 600,
    log_stderr:  bool = False,
) -> str:
    """
    Executa um comando shell de forma assíncrona com timeout.

    Args:
        cmd:          Comando shell completo.
        description:  Texto legível para o log.
        timeout_s:    Timeout em segundos (padrão: 600).
        log_stderr:   Se True, loga stderr em DEBUG.

    Returns:
        Saída stdout decodificada (vazia em caso de falha ou timeout).
    """
    log.info("Executando: %s", description)
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout_s
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            log.warning(
                "Timeout (%ds) excedido: %s — processo encerrado.",
                timeout_s, description,
            )
            raise CommandTimeoutError(description, timeout_s)

        if log_stderr and stderr:
            preview = stderr.decode(errors="ignore")[:400].strip()
            if preview:
                log.debug("stderr [%s]: %s", description, preview)

        return stdout.decode(errors="ignore").strip()

    except FileNotFoundError:
        log.warning("Binário não encontrado: %s", description)
        return ""
    except CommandTimeoutError:
        return ""
    except Exception as exc:  # noqa: BLE001
        log.error("Erro inesperado em '%s': %s", description, exc)
        return ""


async def run_if_available(
    tool:        str,
    cmd:         str,
    description: str,
    timeout_s:   int = 600,
) -> str:
    """
    Executa o comando somente se a ferramenta estiver disponível no PATH.
    Caso contrário, loga aviso e retorna string vazia.
    """
    if not is_available(tool):
        log.warning("'%s' não encontrado — ignorando: %s", tool, description)
        return ""
    return await run(cmd, description, timeout_s)


# ── Parsing de Nuclei ─────────────────────────────────────────────────────────

_SEVERITY_MAP: dict[str, str] = {
    "critical": "CRITICAL",
    "high":     "HIGH",
    "medium":   "MEDIUM",
    "low":      "LOW",
    "info":     "INFO",
    "unknown":  "INFO",
}

_BRACKET_RE = re.compile(r"\[([^\]]+)\]")


def parse_nuclei(path: str | Path) -> list[dict[str, str]]:
    """
    Parseia arquivo de saída texto do Nuclei.

    Formato por linha:
        [template-id] [severity] [protocol] https://target.com/path

    Returns:
        Lista de dicts com chaves: template, severity, protocol, url.
    """
    findings: list[dict[str, str]] = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                line = raw.strip()
                if not line.startswith("["):
                    continue
                fields   = _BRACKET_RE.findall(line)
                template = fields[0] if fields else "unknown"
                severity = _SEVERITY_MAP.get(
                    fields[1].lower() if len(fields) > 1 else "info", "INFO"
                )
                protocol = fields[2] if len(fields) > 2 else ""
                url      = _BRACKET_RE.sub("", line).strip()
                findings.append({
                    "template": template,
                    "severity": severity,
                    "protocol": protocol,
                    "url":      url,
                })
    except OSError:
        pass
    return findings


def group_by_severity(
    findings: list[dict[str, str]],
) -> dict[str, list[dict[str, str]]]:
    """Agrupa findings por severidade na ordem canônica."""
    order: list[str] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    grouped: dict[str, list[dict[str, str]]] = {s: [] for s in order}
    for f in findings:
        grouped.setdefault(f["severity"], []).append(f)
    return grouped


def count_nuclei(path: str | Path) -> int:
    """Conta linhas de finding válidas do Nuclei (começam com '[')."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return sum(1 for ln in fh if ln.startswith("["))
    except OSError:
        return 0
