# NexusRecon v5.0

**Automated Security Reconnaissance** — a professional reconnaissance tool for authorized bug bounty and penetration testing.

```
╔══════════════════════════════════════════════════════════════════════╗
║  NexusRecon v5.0  |  Recon · Crawl · Nuclei · Screenshot · PDF     ║
╚══════════════════════════════════════════════════════════════════════╝
```

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Operating Modes](#operating-modes)
- [Output Structure](#output-structure)
- [PDF Report](#pdf-report)
- [Troubleshooting](#troubleshooting)
- [Disclaimer](#disclaimer)

---

## Features

| Phase | Tools | Highlights |
|-------|-------|-----------|
| **Subdomain Enumeration** | amass · subfinder · assetfinder · crt.sh · HackerTarget · chaos | 6 parallel sources; merge + dedup; active resolution via dnsx |
| **DNS Permutation** | dnsgen + dnsx | Variation generation + massive resolution to discard nonexistent hosts |
| **Alive Check** | httpx | Dedicated threads; guaranteed seed prefixes; clean URL extraction |
| **Deep Crawling** | katana + gau | JS-aware crawl (configurable depth) + historical URLs (Wayback + OTX) |
| **Directory Brute Force** | ffuf + SecLists | Automatic wildcard calibration; configurable wordlist; parsed JSON |
| **Vulnerability Scan** | nuclei (2-pass) | Pass 1: alive.txt (hosts); Pass 2: crawled.txt (URLs). Auto-updated templates |
| **Takeover Check** | nuclei takeover | Explicit template path with tag fallback (v2/v3 compatible) |
| **Screenshots** | gowitness | Automatic version detection (v2.x / v3.x); grid in the PDF report |
| **PDF Report** | reportlab + matplotlib | Premium dark theme; charts; tables; embedded screenshots |
| **Notification** | Discord webhook | Rich embed with all metrics and a risk indicator |

### Technical highlights

- **Fully asynchronous** — `asyncio.gather()` across every parallelizable phase
- **Modular** — each phase is an independent module in `nexus_recon/phases/`, testable in isolation
- **Typed** — type hints throughout the codebase (Python 3.11+)
- **Robust fallbacks** — `subdomains_final` → `subdomains_clean` → `subdomains_raw` in every phase
- **Per-phase timeouts** — no external command can hang the pipeline indefinitely
- **Tool detection** — phases are skipped with a clear warning when the binary is missing
- **Nuclei 2-pass** — first pass over live hosts, second over crawled URLs

---

## Architecture

```
nexusrecon.py                   Entry point (< 15 lines)
config.yaml                     Configuration
pyproject.toml                  Metadata and dependencies
README.md

nexus_recon/
├── __init__.py                 Public exports and __version__
├── __main__.py                 Supports: python -m nexus_recon
├── cli.py                      argparse · setup_logging · main()
├── config.py                   NRConfig — loads and validates config.yaml
├── core.py                     NexusRecon — orchestrates the pipeline
├── report.py                   PDFReport — report generation
├── utils.py                    run · check_tools · parse_nuclei · I/O
├── exceptions.py               Custom exception hierarchy
└── phases/
    ├── __init__.py             Re-exports of all phases
    ├── enum.py                 Phase 1 — Subdomain Enumeration
    ├── permutation.py          Phase 2 — DNS Permutation
    ├── alive.py                Phase 3 — Alive Check
    ├── crawling.py             Phase 4 — Deep Crawling
    ├── dirbrute.py             Phase 5 — Directory Brute Force
    ├── nuclei.py               Phase 6 — Vulnerability Scan
    ├── takeover.py             Phase 7 — Subdomain Takeover
    └── screenshots.py          Phase 8 — Screenshots
```

### Execution flow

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
    Discord webhook          → metrics embed
```

---

## Installation

### Requirements

- Python 3.11 or higher
- Go 1.21 or higher (for the external tools)

### Python dependencies

```bash
pip install aiohttp pyyaml rich matplotlib reportlab numpy
```

Or via pyproject.toml:

```bash
pip install -e .
```

### External tools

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
# or
git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists
```

### Verify installation

```bash
python nexusrecon.py --check-tools
```

---

## Configuration

Edit `config.yaml` before use:

```yaml
# Integrations
discord_webhook: "https://discord.com/api/webhooks/..."
chaos_api_key:   "your-key"

# Performance (tune for your target and network)
threads:    150
rate_limit: 200

# Nuclei
nuclei_update:     true
nuclei_severities: "critical,high,medium"

# Wordlists (uses the first one found)
wordlists:
  - "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
  - "/usr/share/wordlists/dirb/common.txt"

output_base: "reports"
```

---

## Usage

### Standard recon

```bash
python nexusrecon.py example.com
```

### Fast mode (triage, CTF)

```bash
python nexusrecon.py example.com --fast
```

Reduced Amass timeout, no DNS permutation, no directory brute force.

### Full mode (bug bounty)

```bash
python nexusrecon.py example.com --full
```

Includes `low` severity in Nuclei on top of the defaults.

### Custom config file

```bash
python nexusrecon.py example.com --config /path/to/config.yaml
```

### Check tools

```bash
python nexusrecon.py --check-tools
```

### As a Python module

```bash
python -m nexus_recon example.com --fast
```

### Verbose logging

```bash
python nexusrecon.py example.com --log-level DEBUG
```

---

## Operating Modes

| Flag | Amass | DNS Permutation | Dir Brute | Nuclei Severity |
|------|-------|-----------------|-----------|-----------------|
| *(default)* | 8 min | Yes | Yes | critical, high, medium |
| `--fast` | 3 min | No | No | critical, high, medium |
| `--full` | 8 min | Yes | Yes | critical, high, medium, low |

---

## Output Structure

```
reports/
└── example.com/
    └── 2026-04-08_1430/
        │
        ├── amass.txt                  Subdomains via amass
        ├── subfinder.txt              Subdomains via subfinder
        ├── assetfinder.txt            Subdomains via assetfinder
        ├── crtsh.txt                  Subdomains via crt.sh
        ├── hackertarget.txt           Subdomains via HackerTarget
        ├── chaos.txt                  Subdomains via chaos (optional)
        ├── subdomains_raw.txt         Merge of all sources
        ├── subdomains_clean.txt       After active resolution (dnsx)
        │
        ├── permuted_raw.txt           dnsgen output
        ├── permuted_all.txt           Merge of originals + permuted
        ├── subdomains_final_raw.txt   Raw dnsx output
        ├── subdomains_final.txt       Permuted + resolved
        │
        ├── httpx_input.txt            Combined input for httpx
        ├── alive_raw.txt              Raw httpx output
        ├── alive.txt                  Clean URLs of live hosts
        │
        ├── crawled_katana.txt         URLs collected by katana
        ├── gau.txt                    Historical URLs (gau)
        ├── crawled.txt                Final URL merge
        │
        ├── dirbrute.json              ffuf JSON output
        ├── findings_pass1.txt         Nuclei pass 1 (hosts)
        ├── findings_pass2.txt         Nuclei pass 2 (URLs)
        ├── findings.txt               Final findings merge
        ├── takeover.txt               Takeover findings
        │
        ├── screenshots/
        │   └── *.png                  Host screenshots
        │
        ├── pdf_assets/
        │   ├── chart_metrics.png
        │   ├── chart_severity.png
        │   └── chart_pipeline.png
        │
        └── report_example.com.pdf     Final report
```

---

## PDF Report

The report generated with `reportlab` + `matplotlib` includes:

1. **Cover page** — target, date, duration, mode, dynamic risk badge
2. **Engagement Metadata** — scan metadata grid
3. **Objective Summary** — description of the executed scope
4. **Metrics Dashboard** — 10 metric cards in two rows
5. **Visual Analysis** — donut chart (severity) + horizontal bars (metrics) + sparkline (phases)
6. **Pipeline Summary** — full table of the 8 phases with status and volumes
7. **Vulnerability Findings** — summary + detailed table by severity
8. **Subdomain Takeover** — suspects table with status badges
9. **Strategic Roadmap** — immediate actions + follow-up recon (2 columns)
10. **Asset Screenshots** — 2-column grid with up to 16 embedded screenshots
11. **Disclaimer** — discreet legal notice

---

## Troubleshooting

**Nuclei finds no findings**

NexusRecon runs Nuclei in 2 passes (hosts + URLs). If it still finds nothing, check:

```bash
# Templates up to date?
nuclei -update-templates

# Does alive.txt have content?
wc -l reports/example.com/*/alive.txt

# Manual test
nuclei -u https://example.com -tags cves -severity critical,high -silent
```

**FFUF finds no directories**

ffuf uses auto-calibration (`-ac`) to detect wildcards automatically. Check:

```bash
# Does the wordlist exist?
ls -lh /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt

# Manual test
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/... -ac -mc 200,301,403
```

**Gowitness generates no screenshots**

Version detection is automatic. If it still fails:

```bash
gowitness version   # confirms installed version
# Adjust gowitness_bin in config.yaml if the binary is not in PATH
```

**Alive check returns 0 hosts**

The script always injects the main domain as seed before httpx. If it returns 0:

```bash
httpx -u https://example.com -silent -status-code -timeout 12
```

**PDF not generated**

```bash
pip install reportlab matplotlib numpy
```

---

## Disclaimer

This tool was developed exclusively for:

- Bug bounty programs with explicit scope and permission from the target
- Contracted penetration tests with formal authorization
- Lab environments under operator control

Unauthorized use of this tool against third-party systems is **illegal** and may constitute a crime under applicable law (Brazil: Law 12.737/2012; USA: CFAA; EU: NIS2 Directive and related national legislation).

**The author is not responsible for any misuse or illegal use.**

---

## License

MIT License — use, modify, and distribute freely with attribution.

---

*NexusRecon v5.0 — Automated Security Reconnaissance*
