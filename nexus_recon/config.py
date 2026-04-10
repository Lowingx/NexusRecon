"""
nexus_recon.config
~~~~~~~~~~~~~~~~~~
Carregamento, validação e acesso tipado à configuração do NexusRecon.
Todas as chaves têm defaults robustos; o YAML é totalmente opcional.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from .exceptions import ConfigError

log = logging.getLogger("nexus_recon")

# ── Defaults ──────────────────────────────────────────────────────────────────

DEFAULTS: dict[str, Any] = {
    # Integrações / autenticação
    "discord_webhook": "",
    "chaos_api_key":   "",

    # Amass
    "amass_timeout":      8,   # minutos — modo normal
    "amass_timeout_fast": 3,   # minutos — modo fast

    # Performance global
    "threads":    150,
    "rate_limit": 200,

    # Módulos (bool)
    "screenshots":     True,
    "directory_brute": True,
    "takeover_check":  True,
    "dns_permutation": True,
    "port_scan":       False,  # naabu (opcional, desativado por padrão)

    # Nuclei
    "nuclei_update":     True,
    "nuclei_severities": "critical,high,medium",
    "nuclei_tags": (
        "cves,vulnerabilities,exposed-panels,misconfiguration,"
        "default-logins,takeover,ssl,dns,wordpress,tech,network,"
        "exposure,token,api,devops,cloud"
    ),
    "nuclei_timeout": 10,
    "nuclei_retries": 2,

    # HTTPX
    "httpx_timeout": 12,
    "httpx_threads": 50,

    # Katana
    "katana_depth":      10,
    "katana_depth_fast":  3,

    # FFUF
    "ffuf_timeout":  10,
    "ffuf_threads":  80,
    "ffuf_codes":    "200,204,301,302,307,401,403,405,500",

    # Gowitness
    "gowitness_timeout": 20,
    "gowitness_threads": 8,

    # Wordlists (ordem de preferência — usa a primeira encontrada)
    "wordlists": [
        "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt",
        "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ],

    # Caminhos de binários alternativos
    "gau_bin":       "gau",
    "gowitness_bin": "gowitness",
    "nuclei_bin":    "nuclei",
    "ffuf_bin":      "ffuf",
    "naabu_bin":     "naabu",

    # Output
    "output_base": "reports",
}

# Campos que devem ser inteiros positivos
_POSITIVE_INTS = (
    "amass_timeout", "amass_timeout_fast",
    "threads", "rate_limit",
    "nuclei_timeout", "nuclei_retries",
    "httpx_timeout", "httpx_threads",
    "katana_depth", "katana_depth_fast",
    "ffuf_timeout", "ffuf_threads",
    "gowitness_timeout", "gowitness_threads",
)

# Campos que devem ser bool
_BOOLEANS = (
    "screenshots", "directory_brute", "takeover_check",
    "dns_permutation", "nuclei_update", "port_scan",
)


# ── Classe de configuração ────────────────────────────────────────────────────

class NRConfig:
    """
    Configuração imutável do NexusRecon.

    Carrega o YAML (opcional), aplica defaults e valida campos críticos.
    Acesso via atributo: ``cfg.threads``, ``cfg.discord_webhook``, etc.
    """

    def __init__(self, path: str | Path = "config.yaml") -> None:
        self._data: dict[str, Any] = dict(DEFAULTS)
        self._path = Path(path)
        self._load()
        self._validate()

    # ── I/O ──────────────────────────────────────────────────────────────────

    def _load(self) -> None:
        if not self._path.exists():
            log.warning(
                "config.yaml não encontrado em '%s'. Usando valores padrão.",
                self._path,
            )
            return
        try:
            with open(self._path, encoding="utf-8") as fh:
                user = yaml.safe_load(fh) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"Erro ao parsear '{self._path}': {exc}") from exc
        if not isinstance(user, dict):
            raise ConfigError(f"'{self._path}' deve ser um mapeamento YAML.")
        self._data.update(user)
        log.debug("Configuração carregada: %s", self._path)

    def _validate(self) -> None:
        errors: list[str] = []
        for key in _POSITIVE_INTS:
            val = self._data.get(key)
            try:
                iv = int(val)  # type: ignore[arg-type]
                if iv <= 0:
                    raise ValueError
                self._data[key] = iv
            except (TypeError, ValueError):
                errors.append(
                    f"'{key}' deve ser inteiro positivo (recebido: {val!r})"
                )
        for key in _BOOLEANS:
            val = self._data.get(key)
            if not isinstance(val, bool):
                errors.append(f"'{key}' deve ser true/false (recebido: {val!r})")
        if errors:
            raise ConfigError(
                "Erros de configuração:\n  " + "\n  ".join(errors)
            )

    # ── Acesso por atributo ───────────────────────────────────────────────────

    def __getattr__(self, name: str) -> Any:
        try:
            return self._data[name]
        except KeyError:
            raise AttributeError(
                f"NRConfig não possui campo '{name}'"
            ) from None

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    # ── Helpers semânticos ────────────────────────────────────────────────────

    @property
    def has_discord(self) -> bool:
        return bool(self._data.get("discord_webhook", "").strip())

    @property
    def has_chaos(self) -> bool:
        return bool(self._data.get("chaos_api_key", "").strip())

    def best_wordlist(self) -> str | None:
        """Retorna a primeira wordlist disponível na lista de preferência."""
        for wl in self._data.get("wordlists", []):
            if Path(wl).is_file():
                return str(wl)
        return None

    def amass_timeout_for(self, fast: bool) -> int:
        key = "amass_timeout_fast" if fast else "amass_timeout"
        return self._data[key]

    def effective_severities(self, full: bool) -> str:
        if full:
            return "critical,high,medium,low"
        return self._data["nuclei_severities"]

    def katana_depth_for(self, fast: bool) -> int:
        key = "katana_depth_fast" if fast else "katana_depth"
        return self._data[key]

    def __repr__(self) -> str:
        safe = {
            k: v for k, v in self._data.items()
            if not any(w in k for w in ("key", "webhook", "token", "secret"))
        }
        return f"NRConfig({safe})"
