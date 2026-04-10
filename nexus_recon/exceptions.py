"""
nexus_recon.exceptions
~~~~~~~~~~~~~~~~~~~~~~
Hierarquia de exceções do NexusRecon.
"""


class NexusReconError(Exception):
    """Exceção base. Todas as demais herdam desta."""


class ConfigError(NexusReconError):
    """Arquivo de configuração inválido, campo ausente ou tipo incorreto."""


class ToolNotFoundError(NexusReconError):
    """Ferramenta externa não localizada no PATH do sistema."""

    def __init__(self, tool: str) -> None:
        self.tool = tool
        super().__init__(
            f"Ferramenta '{tool}' não encontrada. Instale e adicione ao PATH."
        )


class PhaseError(NexusReconError):
    """Falha crítica em uma fase do pipeline de recon."""

    def __init__(self, phase: str, reason: str) -> None:
        self.phase  = phase
        self.reason = reason
        super().__init__(f"[{phase}] {reason}")


class ReportError(NexusReconError):
    """Falha durante a geração do relatório PDF."""


class CommandTimeoutError(NexusReconError):
    """Timeout ao executar um comando externo."""

    def __init__(self, description: str, timeout_s: int) -> None:
        self.description = description
        self.timeout_s   = timeout_s
        super().__init__(f"Timeout ({timeout_s}s) ao executar: {description}")
