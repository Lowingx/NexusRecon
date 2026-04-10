# NexusRecon v5.0

**Automated Security Reconnaissance** — ferramenta profissional de reconhecimento para bug bounty e pentest autorizado.

```
╔══════════════════════════════════════════════════════════════════════╗
║  NexusRecon v5.0  |  Recon · Crawl · Nuclei · Screenshot · PDF     ║
╚══════════════════════════════════════════════════════════════════════╝
```

---

## Sumário

- [Funcionalidades](#funcionalidades)
- [Arquitetura](#arquitetura)
- [Instalação](#instalação)
- [Configuração](#configuração)
- [Uso](#uso)
- [Modos de Operação](#modos-de-operação)
- [Estrutura de Output](#estrutura-de-output)
- [Relatório PDF](#relatório-pdf)
- [Troubleshooting](#troubleshooting)
- [Disclaimer](#disclaimer)

---

## Funcionalidades

| Fase | Ferramentas | Destaques |
|------|-------------|-----------|
| **Subdomain Enumeration** | amass · subfinder · assetfinder · crt.sh · HackerTarget · chaos | 6 fontes paralelas; merge + dedup; resolução ativa via dnsx |
| **DNS Permutation** | dnsgen + dnsx | Geração de variações + resolução massiva para descartar inexistentes |
| **Alive Check** | httpx | Threads dedicados; seed de prefixos garantido; extração limpa de URLs |
| **Deep Crawling** | katana + gau | Crawl JS-aware (depth configurável) + URLs históricas (Wayback + OTX) |
| **Directory Brute Force** | ffuf + SecLists | Auto-calibration de wildcard; wordlist configurável; JSON parseado |
| **Vulnerability Scan** | nuclei (2-pass) | Pass 1: alive.txt (hosts); Pass 2: crawled.txt (URLs). Templates auto-atualizados |
| **Takeover Check** | nuclei takeover | Template path explícito com fallback para tag (compatível v2/v3) |
| **Screenshots** | gowitness | Detecção automática de versão (v2.x / v3.x); grid no relatório PDF |
| **PDF Report** | reportlab + matplotlib | Dark theme premium; gráficos; tabelas; screenshots embutidos |
| **Notificação** | Discord webhook | Embed rico com todas as métricas e indicador de risco |

### Características técnicas

- **Totalmente assíncrono** — `asyncio.gather()` em todas as fases paralelizáveis
- **Modular** — cada fase é um módulo independente em `nexus_recon/phases/`, testável isoladamente
- **Tipado** — type hints em todo o código (Python 3.11+)
- **Fallback robusto** — `subdomains_final` → `subdomains_clean` → `subdomains_raw` em todas as fases
- **Timeout por fase** — nenhum comando externo trava o pipeline indefinidamente
- **Detecção de ferramentas** — fases são ignoradas com aviso claro quando o binário está ausente
- **Nuclei 2-pass** — primeira passagem em hosts ativos, segunda em URLs crawleadas

---

## Arquitetura

```
nexusrecon.py                   Entry point (< 15 linhas)
config.yaml                     Configuração
pyproject.toml                  Metadados e dependências
README.md

nexus_recon/
├── __init__.py                 Exports públicos e __version__
├── __main__.py                 Suporte a: python -m nexus_recon
├── cli.py                      argparse · setup_logging · main()
├── config.py                   NRConfig — carrega e valida config.yaml
├── core.py                     NexusRecon — orquestra o pipeline
├── report.py                   PDFReport — geração do relatório
├── utils.py                    run · check_tools · parse_nuclei · I/O
├── exceptions.py               Hierarquia de exceções customizadas
└── phases/
    ├── __init__.py             Re-exports de todas as fases
    ├── enum.py                 Fase 1 — Subdomain Enumeration
    ├── permutation.py          Fase 2 — DNS Permutation
    ├── alive.py                Fase 3 — Alive Check
    ├── crawling.py             Fase 4 — Deep Crawling
    ├── dirbrute.py             Fase 5 — Directory Brute Force
    ├── nuclei.py               Fase 6 — Vulnerability Scan
    ├── takeover.py             Fase 7 — Subdomain Takeover
    └── screenshots.py          Fase 8 — Screenshots
```

### Fluxo de execução

```
target (CLI)
    ↓
NRConfig(config.yaml)
    ↓
NexusRecon.run(target, mode)
    ├── run_enum()           → subdomains_clean.txt
    ├── run_permutation()    → subdomains_final.txt
    ├── run_alive_check()    → alive.txt
    ├── run_crawling()       → crawled.txt
    ├── run_dirbrute()       → dirbrute.json
    ├── run_nuclei()         → findings.txt  (2-pass)
    ├── run_takeover()       → takeover.txt
    └── run_screenshots()    → screenshots/*.png
          ↓
    PDFReport.generate()     → report_<target>.pdf
          ↓
    Discord webhook          → embed com métricas
```

---

## Instalação

### Requisitos

- Python 3.11 ou superior
- Go 1.21 ou superior (para ferramentas externas)

### Dependências Python

```bash
pip install aiohttp pyyaml rich matplotlib reportlab numpy
```

Ou via pyproject.toml:

```bash
pip install -e .
```

### Ferramentas externas

```bash
# Subdomain enumeration
go install github.com/owasp-amass/amass/v4/...@master
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest

# DNS
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
pip install dnsgen

# Alive check
go install github.com/projectdiscovery/httpx/cmd/httpx@latest

# Crawling
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest

# Scanning
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest

# Screenshots
go install github.com/sensepost/gowitness@latest

# Wordlists
sudo apt install seclists
# ou
git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists
```

### Verificação

```bash
python nexusrecon.py --check-tools
```

---

## Configuração

Edite o `config.yaml` antes de usar:

```yaml
# Integrações
discord_webhook: "https://discord.com/api/webhooks/..."
chaos_api_key:   "sua-chave"

# Performance (ajuste conforme o alvo e rede)
threads:    150
rate_limit: 200

# Nuclei
nuclei_update:     true
nuclei_severities: "critical,high,medium"

# Wordlists (usa a primeira encontrada)
wordlists:
  - "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
  - "/usr/share/wordlists/dirb/common.txt"

output_base: "reports"
```

---

## Uso

### Recon padrão

```bash
python nexusrecon.py example.com
```

### Modo rápido (triagem, CTF)

```bash
python nexusrecon.py example.com --fast
```

Amass com timeout reduzido, sem permutação DNS, sem directory brute force.

### Modo completo (bug bounty)

```bash
python nexusrecon.py example.com --full
```

Inclui severidade `low` no Nuclei além das padrão.

### Config alternativa

```bash
python nexusrecon.py example.com --config /path/to/config.yaml
```

### Verificar ferramentas

```bash
python nexusrecon.py --check-tools
```

### Como módulo Python

```bash
python -m nexus_recon example.com --fast
```

### Log detalhado

```bash
python nexusrecon.py example.com --log-level DEBUG
```

---

## Modos de Operação

| Flag | Amass | DNS Permutation | Dir Brute | Nuclei Severity |
|------|-------|-----------------|-----------|-----------------|
| *(padrão)* | 8 min | Sim | Sim | critical, high, medium |
| `--fast` | 3 min | Não | Não | critical, high, medium |
| `--full` | 8 min | Sim | Sim | critical, high, medium, low |

---

## Estrutura de Output

```
reports/
└── example.com/
    └── 2026-04-08_1430/
        │
        ├── amass.txt                  Subdomínios via amass
        ├── subfinder.txt              Subdomínios via subfinder
        ├── assetfinder.txt            Subdomínios via assetfinder
        ├── crtsh.txt                  Subdomínios via crt.sh
        ├── hackertarget.txt           Subdomínios via HackerTarget
        ├── chaos.txt                  Subdomínios via chaos (opcional)
        ├── subdomains_raw.txt         Merge de todas as fontes
        ├── subdomains_clean.txt       Após resolução ativa (dnsx)
        │
        ├── permuted_raw.txt           Output do dnsgen
        ├── permuted_all.txt           Merge originais + permutados
        ├── subdomains_final_raw.txt   Saída bruta do dnsx
        ├── subdomains_final.txt       Permutados + resolvidos
        │
        ├── httpx_input.txt            Input combinado para o httpx
        ├── alive_raw.txt              Output bruto do httpx
        ├── alive.txt                  URLs limpas dos hosts ativos
        │
        ├── crawled_katana.txt         URLs coletadas pelo katana
        ├── gau.txt                    URLs históricas (gau)
        ├── crawled.txt                Merge final de URLs
        │
        ├── dirbrute.json              Output JSON do ffuf
        ├── findings_pass1.txt         Nuclei pass 1 (hosts)
        ├── findings_pass2.txt         Nuclei pass 2 (URLs)
        ├── findings.txt               Merge final de findings
        ├── takeover.txt               Findings de takeover
        │
        ├── screenshots/
        │   └── *.png                  Screenshots dos hosts
        │
        ├── pdf_assets/
        │   ├── chart_metrics.png
        │   ├── chart_severity.png
        │   └── chart_pipeline.png
        │
        └── report_example.com.pdf     Relatório final
```

---

## Relatório PDF

O relatório gerado com `reportlab` + `matplotlib` inclui:

1. **Capa** — alvo, data, duração, modo, badge de risco dinâmico
2. **Engagement Metadata** — grade de metadados do scan
3. **Objective Summary** — descrição do escopo executado
4. **Metrics Dashboard** — 10 cards de métricas em duas linhas
5. **Análise Visual** — gráfico de rosca (severity) + barras horizontais (métricas) + sparkline (fases)
6. **Pipeline Summary** — tabela completa das 8 fases com status e volumes
7. **Vulnerability Findings** — resumo + tabela detalhada por severidade
8. **Subdomain Takeover** — tabela de suspects com badge de status
9. **Strategic Roadmap** — ações imediatas + follow-up recon (2 colunas)
10. **Asset Screenshots** — grid 2 colunas com até 16 screenshots embutidos
11. **Disclaimer** — aviso legal discreto

---

## Troubleshooting

**Nuclei não detecta findings**

O NexusRecon executa o Nuclei em 2 passagens (hosts + URLs). Se ainda não detectar nada, verifique:

```bash
# Templates atualizados?
nuclei -update-templates

# alive.txt tem conteúdo?
wc -l reports/example.com/*/alive.txt

# Teste manual
nuclei -u https://example.com -tags cves -severity critical,high -silent
```

**FFUF não encontra diretórios**

O ffuf usa auto-calibration (`-ac`) para detectar wildcards automaticamente. Verifique:

```bash
# Wordlist existe?
ls -lh /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt

# Teste manual
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/... -ac -mc 200,301,403
```

**Gowitness não gera screenshots**

A detecção de versão é automática. Se ainda falhar:

```bash
gowitness version   # confirma versão instalada
# Ajuste gowitness_bin no config.yaml se o binário não estiver no PATH
```

**Alive check retorna 0 hosts**

O script sempre injeta seed do domínio principal antes do httpx. Se retornar 0:

```bash
httpx -u https://example.com -silent -status-code -timeout 12
```

**PDF não gerado**

```bash
pip install reportlab matplotlib numpy
```

---

## Disclaimer

Esta ferramenta foi desenvolvida exclusivamente para uso em:

- Programas de bug bounty com escopo e permissão explícita do alvo
- Testes de penetração contratados com autorização formal
- Ambientes de laboratório sob controle do operador

O uso não autorizado desta ferramenta contra sistemas de terceiros é **ilegal** e pode constituir crime nos termos da legislação aplicável (Brasil: Lei 12.737/2012; EUA: CFAA; UE: Diretiva NIS2 e legislações nacionais derivadas).

**O autor não se responsabiliza por qualquer uso indevido ou ilegal.**

---

## Licença

MIT License — use, modifique e distribua livremente com atribuição.

---

*NexusRecon v5.0 — Automated Security Reconnaissance*
