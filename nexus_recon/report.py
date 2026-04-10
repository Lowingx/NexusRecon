"""
nexus_recon.report
~~~~~~~~~~~~~~~~~~
Geração do relatório PDF ultra-premium do NexusRecon v5.0.

Stack: matplotlib (gráficos) + reportlab (layout PDF).

Design: dark cyber premium inspirado em Mandiant M-Trends / CrowdStrike GTR.
  - Paleta consistente de 14 cores nomeadas semanticamente
  - Flowables customizados desenhados diretamente no canvas
  - Três gráficos matplotlib independentes
  - Tabelas com alternância de linhas, headers coloridos por severidade
  - Screenshots dos hosts no final do documento
  - Rodapé e header em todas as páginas via BaseDocTemplate
"""

from __future__ import annotations

import io
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from .exceptions import ReportError
from .utils import group_by_severity, parse_nuclei

log = logging.getLogger("nexus_recon")

# ── Deps opcionais ────────────────────────────────────────────────────────────

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    HAS_MPL = True
except ImportError:
    HAS_MPL = False

try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        HRFlowable,
        Image,
        KeepTogether,
        PageTemplate,
        Paragraph,
        Spacer,
        Table,
        TableStyle,
    )
    from reportlab.platypus.flowables import Flowable
    HAS_RL = True
except ImportError:
    HAS_RL = False

# ══════════════════════════════════════════════════════════════════════════════
# PALETTE
# ══════════════════════════════════════════════════════════════════════════════

P: dict[str, str] = {
    "bg_page":    "#09090F",
    "bg_card":    "#0E0E18",
    "bg_mid":     "#13131F",
    "bg_alt":     "#111119",
    "accent":     "#00D4FF",
    "accent_dim": "#006680",
    "red":        "#FF2D55",
    "orange":     "#FF6B35",
    "yellow":     "#FFD60A",
    "blue":       "#007AFF",
    "gray":       "#636366",
    "success":    "#32D74B",
    "text_pri":   "#F2F2F7",
    "text_sec":   "#8E8E93",
    "text_dim":   "#3A3A3C",
    "border":     "#1C1C28",
}

SEV_COLOR = {
    "CRITICAL": P["red"],
    "HIGH":     P["orange"],
    "MEDIUM":   P["yellow"],
    "LOW":      P["blue"],
    "INFO":     P["gray"],
}
SEV_TEXT = {
    "CRITICAL": "#FFFFFF",
    "HIGH":     "#FFFFFF",
    "MEDIUM":   "#09090F",
    "LOW":      "#FFFFFF",
    "INFO":     "#FFFFFF",
}


def _rl(h: str) -> "colors.HexColor":
    return colors.HexColor(h)


# ══════════════════════════════════════════════════════════════════════════════
# GEOMETRY
# ══════════════════════════════════════════════════════════════════════════════

PAGE_W, PAGE_H = A4
ML = 1.5 * cm
MR = 1.5 * cm
MT = 1.4 * cm
MB = 1.8 * cm
CW = PAGE_W - ML - MR   # content width


# ══════════════════════════════════════════════════════════════════════════════
# CUSTOM FLOWABLES
# ══════════════════════════════════════════════════════════════════════════════

class _SeverityBadge(Flowable):
    W = 1.8 * cm
    H = 0.42 * cm

    def __init__(self, severity: str) -> None:
        super().__init__()
        self.severity = severity
        self.width    = self.W
        self.height   = self.H

    def draw(self) -> None:
        c = self.canv
        c.setFillColor(_rl(SEV_COLOR.get(self.severity, P["gray"])))
        c.roundRect(0, 0, self.W, self.H, 2, stroke=0, fill=1)
        c.setFillColor(_rl(SEV_TEXT.get(self.severity, "#FFFFFF")))
        c.setFont("Helvetica-Bold", 5.5)
        c.drawCentredString(self.W / 2, self.H / 2 - 2, self.severity)

    def wrap(self, *_: Any) -> tuple[float, float]:
        return self.W, self.H


class _MetricCard(Flowable):
    def __init__(
        self,
        label: str, value: str, accent: str = "#00D4FF",
        sub: str = "", width: float = 3.2 * cm, height: float = 2.4 * cm,
    ) -> None:
        super().__init__()
        self.label  = label
        self.value  = value
        self.accent = accent
        self.sub    = sub
        self.width  = width
        self.height = height

    def draw(self) -> None:
        c = self.canv
        w, h = self.width, self.height
        c.setFillColor(_rl(P["bg_card"]))
        c.roundRect(0, 0, w, h, 3, stroke=0, fill=1)
        c.setStrokeColor(_rl(P["border"]))
        c.setLineWidth(0.4)
        c.roundRect(0, 0, w, h, 3, stroke=1, fill=0)
        c.setFillColor(_rl(self.accent))
        c.rect(0, h - 3, w, 3, stroke=0, fill=1)
        c.setFillColor(_rl(P["text_sec"]))
        c.setFont("Helvetica", 5.5)
        c.drawCentredString(w / 2, h - 14, self.label.upper())
        sz = 18 if len(self.value) <= 5 else (14 if len(self.value) <= 8 else 11)
        c.setFillColor(_rl(self.accent))
        c.setFont("Helvetica-Bold", sz)
        c.drawCentredString(w / 2, h / 2 - sz / 2 + 2, self.value)
        if self.sub:
            c.setFillColor(_rl(P["text_dim"]))
            c.setFont("Helvetica", 4.8)
            c.drawCentredString(w / 2, 4, self.sub)

    def wrap(self, *_: Any) -> tuple[float, float]:
        return self.width, self.height


class _SectionHeader(Flowable):
    def __init__(self, title: str) -> None:
        super().__init__()
        self.title  = title
        self.width  = CW
        self.height = 0.7 * cm

    def draw(self) -> None:
        c = self.canv
        h = self.height
        c.setFillColor(_rl(P["accent"]))
        c.rect(0, 3, 3.5, h - 5, stroke=0, fill=1)
        c.setFillColor(_rl(P["text_pri"]))
        c.setFont("Helvetica-Bold", 10)
        c.drawString(10, h / 2 - 4, self.title.upper())
        tw = len(self.title) * 6.5 + 14
        c.setStrokeColor(_rl(P["border"]))
        c.setLineWidth(0.5)
        c.line(tw, h / 2 - 1, CW, h / 2 - 1)

    def wrap(self, *_: Any) -> tuple[float, float]:
        return self.width, self.height


class _CoverBanner(Flowable):
    def __init__(
        self,
        target: str, mode: str, timestamp: str,
        risk: str, findings: int, takeovers: int,
    ) -> None:
        super().__init__()
        self.target    = target
        self.mode      = mode
        self.timestamp = timestamp
        self.risk      = risk
        self.findings  = findings
        self.takeovers = takeovers
        self.width     = CW
        self.height    = 6.8 * cm

    def _rc(self) -> str:
        return {
            "CRITICAL": P["red"], "HIGH": P["orange"],
            "MEDIUM": P["yellow"], "LOW": P["blue"],
        }.get(self.risk, P["gray"])

    def draw(self) -> None:  # noqa: PLR0915
        c  = self.canv
        w  = self.width
        h  = self.height
        rc = self._rc()

        # Gradient background
        for i in range(16):
            t = i / 16
            rv = int(0x09 + (0x00 - 0x09) * t)
            gv = int(0x09 + (0x0E - 0x09) * t)
            bv = int(0x0F + (0x1E - 0x0F) * t)
            c.setFillColorRGB(rv / 255, gv / 255, bv / 255)
            band = h / 16 + 1
            c.rect(0, h - (i + 1) * h / 16, w, band, stroke=0, fill=1)

        # Dot grid
        c.setFillColor(_rl(P["border"]))
        for xi in range(0, int(w), 14):
            for yi in range(0, int(h), 14):
                c.circle(xi + 7, yi + 4, 0.55, stroke=0, fill=1)

        # Top accent line + left bar
        c.setFillColor(_rl(P["accent"]))
        c.rect(0, h - 2, w, 2, stroke=0, fill=1)
        c.rect(0, 0, 4, h - 2, stroke=0, fill=1)

        # Title
        c.setFillColor(_rl(P["accent"]))
        c.setFont("Helvetica-Bold", 28)
        c.drawString(16, h - 42, "NEXUSRECON")
        c.setFillColor(_rl(P["text_sec"]))
        c.setFont("Helvetica", 28)
        c.drawString(16 + 28 * 7.8, h - 42, " v5.0")

        # Subtitle
        c.setFillColor(_rl(P["text_sec"]))
        c.setFont("Helvetica", 9)
        c.drawString(16, h - 56,
                     "Security Reconnaissance Report  ·  Automated Recon Pipeline")

        # Divider
        c.setStrokeColor(_rl(P["accent_dim"]))
        c.setLineWidth(0.5)
        c.line(16, h - 66, w - 12, h - 66)

        # Metadata row
        x = 16
        for key, val in [("TARGET", self.target), ("MODE", self.mode.upper()),
                          ("DATE", self.timestamp)]:
            c.setFillColor(_rl(P["text_sec"]))
            c.setFont("Helvetica", 6)
            c.drawString(x, h - 80, key)
            c.setFillColor(_rl(P["text_pri"]))
            c.setFont("Helvetica-Bold", 9)
            c.drawString(x, h - 91, str(val))
            x += max(len(str(val)) * 6.8, 80)

        # Risk badge
        bx, by, bw, bh = w - 82, h - 98, 70, 52
        c.setFillColor(_rl(P["bg_card"]))
        c.roundRect(bx, by, bw, bh, 4, stroke=0, fill=1)
        c.setStrokeColor(_rl(rc))
        c.setLineWidth(1.2)
        c.roundRect(bx, by, bw, bh, 4, stroke=1, fill=0)
        c.setFillColor(_rl(rc))
        c.rect(bx, by + bh - 3, bw, 3, stroke=0, fill=1)
        c.setFillColor(_rl(P["text_sec"]))
        c.setFont("Helvetica", 5.5)
        c.drawCentredString(bx + bw / 2, by + bh - 14, "OVERALL RISK")
        c.setFillColor(_rl(rc))
        c.setFont("Helvetica-Bold", 15)
        c.drawCentredString(bx + bw / 2, by + bh / 2 - 10, self.risk)
        c.setFillColor(_rl(P["text_sec"]))
        c.setFont("Helvetica", 5)
        c.drawCentredString(bx + bw / 2, by + 6,
                            f"{self.findings} findings · {self.takeovers} takeover(s)")

    def wrap(self, *_: Any) -> tuple[float, float]:
        return self.width, self.height


# ══════════════════════════════════════════════════════════════════════════════
# MATPLOTLIB CHARTS
# ══════════════════════════════════════════════════════════════════════════════

def _dark_fig(figsize: tuple[float, float]) -> tuple["plt.Figure", "plt.Axes"]:
    fig, ax = plt.subplots(figsize=figsize, facecolor=P["bg_card"])
    ax.set_facecolor(P["bg_mid"])
    ax.tick_params(colors=P["text_sec"], labelsize=7.5)
    for sp in ax.spines.values():
        sp.set_color(P["border"])
    return fig, ax


def _buf(fig: "plt.Figure", dpi: int = 160) -> io.BytesIO:
    b = io.BytesIO()
    fig.savefig(b, format="png", dpi=dpi,
                bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    b.seek(0)
    return b


def chart_donut(findings: list[dict]) -> io.BytesIO | None:
    if not HAS_MPL or not findings:
        return None
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    if not counts:
        return None
    order  = [s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] if s in counts]
    sizes  = [counts[s] for s in order]
    clrs   = [SEV_COLOR[s] for s in order]
    total  = sum(sizes)

    fig, ax = _dark_fig((4.2, 3.8))
    ax.set_facecolor(P["bg_card"])
    wedges, _ = ax.pie(
        sizes, colors=clrs, startangle=90,
        wedgeprops=dict(width=0.52, edgecolor=P["bg_card"], linewidth=2.2),
        radius=1.0,
    )
    ax.pie(sizes, colors=[c + "22" for c in clrs], startangle=90,
           wedgeprops=dict(width=0.07, edgecolor="none"), radius=1.08)
    for wedge, sev, cnt in zip(wedges, order, sizes):
        angle = (wedge.theta1 + wedge.theta2) / 2
        rad   = np.deg2rad(angle)
        ax.annotate(
            f"{sev}\n{cnt}",
            xy=(np.cos(rad) * 0.78, np.sin(rad) * 0.78),
            xytext=(np.cos(rad) * 1.26, np.sin(rad) * 1.26),
            ha="left" if np.cos(rad) > 0 else "right",
            va="center", fontsize=6.5, color=SEV_COLOR[sev], fontweight="bold",
            arrowprops=dict(arrowstyle="-", color=SEV_COLOR[sev] + "99", lw=0.8),
        )
    ax.text(0,  0.1,  str(total), ha="center", va="center",
            fontsize=22, fontweight="bold", color=P["text_pri"])
    ax.text(0, -0.22, "TOTAL", ha="center", va="center",
            fontsize=6, color=P["text_sec"])
    ax.set_title("Severity Distribution", fontsize=9,
                 fontweight="bold", color=P["text_pri"], pad=10)
    fig.tight_layout(pad=0.4)
    return _buf(fig)


def chart_metrics(results: dict) -> io.BytesIO | None:
    if not HAS_MPL:
        return None
    labels = ["Subdomains", "Permuted", "Alive Hosts",
               "URLs", "Dir Paths", "Findings", "Takeovers"]
    values = [
        results.get("subdomains", 0), results.get("permuted",   0),
        results.get("alive",      0), results.get("urls",       0),
        results.get("dirbrute",   0), results.get("findings",   0),
        results.get("takeovers",  0),
    ]
    clrs = [P["accent"], P["accent_dim"], P["success"],
            P["text_sec"], P["text_sec"],  P["red"],    P["orange"]]
    fig, ax = _dark_fig((6.0, 3.4))
    y = range(len(labels))
    ax.barh(y, values, color=[c + "28" for c in clrs], edgecolor="none", height=0.72)
    bars = ax.barh(y, values, color=clrs, edgecolor="none", height=0.52)
    mx = max(values, default=1) or 1
    for bar, val, col in zip(bars, values, clrs):
        if val:
            ax.text(bar.get_width() + mx * 0.016,
                    bar.get_y() + bar.get_height() / 2,
                    f"{val:,}", va="center", ha="left",
                    color=col, fontsize=7.5, fontweight="bold")
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels, fontsize=8, color=P["text_sec"])
    ax.set_xlim(0, mx * 1.22)
    ax.set_title("Recon Metrics Overview", fontsize=9,
                 fontweight="bold", color=P["text_pri"], pad=8)
    ax.grid(axis="x", color=P["border"], linewidth=0.4, linestyle="--", alpha=0.6)
    ax.set_axisbelow(True)
    ax.tick_params(axis="x", colors=P["border"])
    ax.tick_params(axis="y", length=0)
    fig.tight_layout(pad=0.5)
    return _buf(fig)


def chart_pipeline(results: dict) -> io.BytesIO | None:
    if not HAS_MPL:
        return None
    phases = [
        ("Enum",     results.get("subdomains",  0), P["accent"]),
        ("Perm",     results.get("permuted",    0), P["accent_dim"]),
        ("Alive",    results.get("alive",       0), P["success"]),
        ("Crawl",    results.get("urls",        0), P["text_sec"]),
        ("DirBrute", results.get("dirbrute",    0), P["text_sec"]),
        ("Nuclei",   results.get("findings",    0), P["red"]),
        ("Takeover", results.get("takeovers",   0), P["orange"]),
        ("Screens",  results.get("screenshots", 0), P["blue"]),
    ]
    names  = [p[0] for p in phases]
    values = [p[1] for p in phases]
    clrs   = [p[2] for p in phases]
    mx     = max(values, default=1) or 1

    fig, ax = plt.subplots(figsize=(5.8, 1.6), facecolor=P["bg_card"])
    ax.set_facecolor(P["bg_card"])
    for i, (name, val, col) in enumerate(zip(names, values, clrs)):
        ax.barh(0, 1, left=i, height=0.50,
                color=P["bg_mid"], edgecolor=P["border"], linewidth=0.4)
        fill = (val / mx) * 0.93
        ax.barh(0, fill, left=i + 0.035, height=0.40,
                color=col + "CC", edgecolor="none")
        if val:
            ax.plot(i + fill + 0.035, 0, "o", color=col, ms=3.5, zorder=5)
        ax.text(i + 0.5, -0.44, name, ha="center", va="top",
                fontsize=5.5, color=P["text_sec"])
        ax.text(i + 0.5, 0.57, f"{val:,}", ha="center", va="bottom",
                fontsize=6, color=col, fontweight="bold")
    ax.set_xlim(0, len(phases))
    ax.set_ylim(-0.72, 0.92)
    ax.axis("off")
    ax.set_title("Pipeline Phase Volumes", fontsize=7.5,
                 fontweight="bold", color=P["text_sec"], pad=3)
    fig.tight_layout(pad=0.3)
    return _buf(fig)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE CALLBACK
# ══════════════════════════════════════════════════════════════════════════════

def _draw_page(canvas: Any, doc: Any) -> None:
    canvas.saveState()
    # Background
    canvas.setFillColor(_rl(P["bg_page"]))
    canvas.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
    # Dot grid
    canvas.setFillColor(_rl(P["border"]))
    for xi in range(0, int(PAGE_W), 22):
        for yi in range(0, int(PAGE_H), 22):
            canvas.circle(xi, yi, 0.5, stroke=0, fill=1)
    # Top bar
    canvas.setFillColor(_rl(P["bg_card"]))
    canvas.rect(0, PAGE_H - 18, PAGE_W, 18, stroke=0, fill=1)
    canvas.setFillColor(_rl(P["accent"]))
    canvas.rect(0, PAGE_H - 20, PAGE_W, 2, stroke=0, fill=1)
    canvas.setFillColor(_rl(P["text_sec"]))
    canvas.setFont("Helvetica", 5.5)
    canvas.drawString(ML, PAGE_H - 12.5, "NEXUSRECON v5.0")
    canvas.drawCentredString(PAGE_W / 2, PAGE_H - 12.5,
                             "CLASSIFIED — INTERNAL USE ONLY")
    canvas.drawRightString(PAGE_W - MR, PAGE_H - 12.5,
                           f"TARGET: {getattr(doc, '_target', '')}")
    # Bottom bar
    canvas.setFillColor(_rl(P["bg_card"]))
    canvas.rect(0, 0, PAGE_W, 16, stroke=0, fill=1)
    canvas.setFillColor(_rl(P["accent"]))
    canvas.rect(0, 15.5, PAGE_W, 0.8, stroke=0, fill=1)
    canvas.setFillColor(_rl(P["text_dim"]))
    canvas.setFont("Helvetica", 5.5)
    canvas.drawString(ML, 5.5,
                      "NexusRecon v5.0  ·  Automated Security Reconnaissance"
                      "  ·  Authorized Engagement Only")
    canvas.drawRightString(PAGE_W - MR, 5.5, f"Page {doc.page}")
    canvas.restoreState()


# ══════════════════════════════════════════════════════════════════════════════
# TABLE HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _base_ts(hbg: str = P["bg_mid"]) -> list:
    return [
        ("BACKGROUND",     (0, 0), (-1, 0),  _rl(hbg)),
        ("FONTNAME",       (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",       (0, 0), (-1, 0),  6.5),
        ("TEXTCOLOR",      (0, 0), (-1, 0),  _rl(P["text_sec"])),
        ("TOPPADDING",     (0, 0), (-1, 0),  5),
        ("BOTTOMPADDING",  (0, 0), (-1, 0),  5),
        ("FONTNAME",       (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",       (0, 1), (-1, -1), 7.5),
        ("TEXTCOLOR",      (0, 1), (-1, -1), _rl(P["text_pri"])),
        ("TOPPADDING",     (0, 1), (-1, -1), 5),
        ("BOTTOMPADDING",  (0, 1), (-1, -1), 5),
        ("LEFTPADDING",    (0, 0), (-1, -1), 7),
        ("RIGHTPADDING",   (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [_rl(P["bg_card"]), _rl(P["bg_alt"])]),
        ("LINEBELOW",      (0, 0), (-1, 0),  0.5, _rl(P["accent_dim"])),
        ("LINEBELOW",      (0, 1), (-1, -2), 0.3, _rl(P["border"])),
        ("BOX",            (0, 0), (-1, -1), 0.5, _rl(P["border"])),
        ("VALIGN",         (0, 0), (-1, -1), "MIDDLE"),
    ]


def _ps(name: str, **kw: Any) -> ParagraphStyle:
    return ParagraphStyle(name, **kw)


def _styles() -> dict[str, ParagraphStyle]:
    return {
        "body":    _ps("Body",   fontSize=8,   fontName="Helvetica",
                        textColor=_rl(P["text_pri"]), leading=12, spaceAfter=3),
        "small":   _ps("Small",  fontSize=6.5, fontName="Helvetica",
                        textColor=_rl(P["text_sec"]), leading=10, spaceAfter=2),
        "code":    _ps("Code",   fontSize=7,   fontName="Courier",
                        textColor=_rl(P["accent"]),   leading=11, spaceAfter=2),
        "label":   _ps("Label",  fontSize=6,   fontName="Helvetica-Bold",
                        textColor=_rl(P["text_sec"]), spaceAfter=1),
        "value":   _ps("Value",  fontSize=8.5, fontName="Helvetica-Bold",
                        textColor=_rl(P["text_pri"]), spaceAfter=4),
        "th":      _ps("TH",     fontSize=6.5, fontName="Helvetica-Bold",
                        textColor=_rl(P["text_sec"]), alignment=TA_LEFT),
        "td":      _ps("TD",     fontSize=7.5, fontName="Helvetica",
                        textColor=_rl(P["text_pri"]), leading=11),
        "td_mono": _ps("TDMono", fontSize=7,   fontName="Courier",
                        textColor=_rl(P["accent"]),   leading=11),
        "disc":    _ps("Disc",   fontSize=6,   fontName="Helvetica",
                        textColor=_rl(P["text_dim"]), leading=9, alignment=TA_CENTER),
    }


def _sp(h: float = 0.3) -> Spacer:
    return Spacer(1, h * cm)


def _hr(col: str = P["border"], t: float = 0.4) -> HRFlowable:
    return HRFlowable(width="100%", thickness=t,
                      color=_rl(col), spaceAfter=4, spaceBefore=4)


def _card_row(items: list[tuple], card_w: float | None = None) -> Table:
    n = len(items)
    w = card_w or (CW / n - 3)
    cells = [_MetricCard(lab, val, col, sub, w, 2.4 * cm)
             for lab, val, col, sub in items]
    t = Table([cells], colWidths=[w + 3] * n)
    t.setStyle(TableStyle([
        ("LEFTPADDING",   (0, 0), (-1, -1), 2),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 2),
        ("TOPPADDING",    (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return t


def _info_grid(items: list[tuple], s: dict, cols: int = 3) -> Table:
    rows, row = [], []
    for i, (k, v) in enumerate(items):
        row.extend([Paragraph(k.upper(), s["label"]),
                    Paragraph(str(v), s["value"])])
        if (i + 1) % cols == 0:
            rows.append(row)
            row = []
    if row:
        while len(row) < cols * 2:
            row.extend([Paragraph("", s["label"]), Paragraph("", s["value"])])
        rows.append(row)
    cw = CW / (cols * 2)
    t = Table(rows, colWidths=[cw] * (cols * 2))
    t.setStyle(TableStyle([
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(P["bg_card"])),
        ("BOX",           (0, 0), (-1, -1), 0.4, _rl(P["border"])),
    ]))
    return t


def _objective_box(target: str, s: dict) -> Table:
    body = (
        f"Automated passive and active reconnaissance of <b>{target}</b>. "
        "Scope: subdomain enumeration, DNS permutation, alive-host validation, "
        "deep crawling (JS-aware), directory brute-forcing, vulnerability scanning "
        "via Nuclei (two-pass), subdomain takeover detection, and visual asset capture. "
        "All activity conducted within authorized engagement scope."
    )
    t = Table([[Paragraph(body, s["body"])]], colWidths=[CW])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(P["bg_card"])),
        ("BOX",           (0, 0), (-1, -1), 0.5, _rl(P["accent_dim"])),
        ("LINEABOVE",     (0, 0), (-1, 0),  2.5, _rl(P["accent"])),
        ("LEFTPADDING",   (0, 0), (-1, -1), 10),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 10),
        ("TOPPADDING",    (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    return t


def _sev_header(sev: str, count: int) -> Table:
    t = Table(
        [[Paragraph(f"  {sev}  —  {count} finding(s)", _ps(
            f"SH{sev}", fontSize=8, fontName="Helvetica-Bold",
            textColor=_rl(SEV_TEXT[sev]),
        ))]],
        colWidths=[CW],
    )
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(SEV_COLOR[sev])),
        ("LEFTPADDING",   (0, 0), (-1, -1), 7),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def _findings_summary(grouped: dict, s: dict) -> Table:
    rows = [[Paragraph(h, s["th"]) for h in
             ["SEVERITY", "COUNT", "% OF TOTAL", "EXAMPLE TEMPLATE"]]]
    total = sum(len(v) for v in grouped.values())
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        grp = grouped.get(sev, [])
        if not grp:
            continue
        pct = f"{len(grp) / total * 100:.1f}%" if total else "0%"
        ex  = grp[0]["template"]
        ex  = ex[:46] + "…" if len(ex) > 46 else ex
        rows.append([
            _SeverityBadge(sev),
            Paragraph(str(len(grp)), s["td"]),
            Paragraph(pct, s["td"]),
            Paragraph(ex, s["td_mono"]),
        ])
    t = Table(rows, colWidths=[2.0*cm, 1.4*cm, 1.8*cm, CW - 5.2*cm])
    t.setStyle(TableStyle(_base_ts()))
    return t


def _findings_detail(findings: list[dict], s: dict, max_rows: int = 50) -> Table:
    rows = [[Paragraph(h, s["th"]) for h in
             ["SEV", "TEMPLATE", "PROTO", "URL / HOST"]]]
    for f in findings[:max_rows]:
        url = f["url"]
        url = url[:74] + "…" if len(url) > 74 else url
        rows.append([
            _SeverityBadge(f["severity"]),
            Paragraph(f["template"][:52], s["td_mono"]),
            Paragraph(f.get("protocol", "")[:10], s["td"]),
            Paragraph(url, s["td_mono"]),
        ])
    if len(findings) > max_rows:
        rows.append([
            Paragraph("…", s["td"]),
            Paragraph(f"+ {len(findings) - max_rows} findings adicionais", s["small"]),
            Paragraph("", s["td"]),
            Paragraph("", s["td"]),
        ])
    t = Table(rows, colWidths=[2.0*cm, 5.2*cm, 1.6*cm, CW - 8.8*cm])
    t.setStyle(TableStyle(_base_ts()))
    return t


def _pipeline_table(results: dict, s: dict) -> Table:
    sc_map = {
        "COMPLETE": P["success"], "FINDINGS": P["red"],
        "REVIEW": P["orange"],    "SKIPPED": P["gray"],
    }
    phases = [
        ("01", "Subdomain Enum",
         "amass · subfinder · assetfinder · crt.sh · hackertarget",
         f"{results.get('subdomains', 0):,}", "COMPLETE"),
        ("02", "DNS Permutation", "dnsgen · dnsx",
         f"{results.get('permuted',   0):,}", "COMPLETE"),
        ("03", "Alive Check",     "httpx",
         f"{results.get('alive',      0):,} hosts", "COMPLETE"),
        ("04", "Deep Crawling",   "katana · gau",
         f"{results.get('urls',       0):,} URLs", "COMPLETE"),
        ("05", "Directory Brute", "ffuf · SecLists (auto-calibration)",
         f"{results.get('dirbrute',   0):,} paths", "COMPLETE"),
        ("06", "Vuln Scan",       "nuclei (2-pass: hosts + URLs)",
         f"{results.get('findings',   0):,} findings",
         "FINDINGS" if results.get("findings",   0) > 0 else "COMPLETE"),
        ("07", "Takeover Check",  "nuclei takeover templates",
         f"{results.get('takeovers',  0):,} suspects",
         "REVIEW" if results.get("takeovers",  0) > 0 else "COMPLETE"),
        ("08", "Screenshots",     "gowitness (auto v2/v3)",
         f"{results.get('screenshots',0):,} PNG", "COMPLETE"),
    ]
    rows = [[Paragraph(h, s["th"])
             for h in ["#", "PHASE", "TOOLS", "RESULTS", "STATUS"]]]
    for num, name, tools, result, status in phases:
        sc = sc_map.get(status, P["gray"])
        rows.append([
            Paragraph(num, _ps(f"PN{num}", fontSize=7, fontName="Helvetica-Bold",
                                textColor=_rl(P["accent"]))),
            Paragraph(name, s["td"]),
            Paragraph(tools, s["small"]),
            Paragraph(result, s["td_mono"]),
            Paragraph(status, _ps(f"PS{num}", fontSize=6.5, fontName="Helvetica-Bold",
                                   textColor=_rl(sc))),
        ])
    t = Table(rows,
              colWidths=[0.7*cm, 3.2*cm, CW * 0.38, 3.0*cm, 1.8*cm])
    t.setStyle(TableStyle(_base_ts()))
    return t


def _warning_box(text: str, color: str, s: dict) -> Table:
    t = Table([[Paragraph(f"<b>WARNING</b> — {text}", s["body"])]], colWidths=[CW])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(color + "18")),
        ("LINEABOVE",     (0, 0), (-1, 0),  2, _rl(color)),
        ("BOX",           (0, 0), (-1, -1), 0.4, _rl(color + "55")),
        ("LEFTPADDING",   (0, 0), (-1, -1), 9),
        ("TOPPADDING",    (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return t


def _action_item(num: str, color: str, title: str, body: str, cw: float) -> Table:
    nc = Table([[Paragraph(num, _ps(
        f"AN{num}{color}", fontSize=10, fontName="Helvetica-Bold",
        textColor=_rl(color), alignment=TA_CENTER,
    ))]],
    colWidths=[0.75 * cm])
    nc.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(color + "1E")),
        ("BOX",           (0, 0), (-1, -1), 0.5, _rl(color)),
        ("TOPPADDING",    (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING",   (0, 0), (-1, -1), 0),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 0),
    ]))
    tc = Paragraph(f"<b>{title}</b><br/>{body}",
                   _ps(f"AB{num}", fontSize=7.5, fontName="Helvetica",
                        textColor=_rl(P["text_pri"]), leading=11))
    t = Table([[nc, tc]], colWidths=[0.95 * cm, cw - 1.2 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(P["bg_card"])),
        ("BOX",           (0, 0), (-1, -1), 0.3, _rl(P["border"])),
        ("LEFTPADDING",   (1, 0), (1, -1),  8),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 6),
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
    ]))
    return t


def _roadmap_col(items: list, header: str, hcolor: str, cw: float) -> Table:
    hr = Table([[Paragraph(header, _ps(
        f"RH{header}", fontSize=7, fontName="Helvetica-Bold",
        textColor=_rl(hcolor),
    ))]], colWidths=[cw])
    hr.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), _rl(hcolor + "18")),
        ("LINEABOVE",     (0, 0), (-1, 0),  2, _rl(hcolor)),
        ("BOX",           (0, 0), (-1, -1), 0.3, _rl(P["border"])),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    all_rows = [[hr]] + [[_action_item(*i, cw)] for i in items]
    t = Table(all_rows, colWidths=[cw])
    t.setStyle(TableStyle([
        ("TOPPADDING",    (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("LEFTPADDING",   (0, 0), (-1, -1), 0),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 0),
    ]))
    return t


def _screenshots_grid(png_paths: list[Path], s: dict) -> list:
    """Monta grid 2 colunas com screenshots para o relatório."""
    if not png_paths:
        return []
    elements: list = [
        _sp(0.42),
        _SectionHeader("Asset Screenshots"),
        _sp(0.15),
        Table([[Paragraph(
            f"Screenshots capturados dos {len(png_paths)} hosts ativos "
            "durante a fase de reconhecimento visual.",
            s["small"],
        )]], colWidths=[CW], style=TableStyle([
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING",  (0, 0), (-1, -1), 0),
        ])),
        _sp(0.2),
    ]

    IMG_W = (CW - 0.3 * cm) / 2
    IMG_H = IMG_W * 0.62  # aspect ratio

    # Agrupa em pares (grid 2 colunas)
    for i in range(0, min(len(png_paths), 16), 2):
        pair = png_paths[i:i + 2]
        row_cells = []
        for png in pair:
            try:
                img = Image(str(png), width=IMG_W, height=IMG_H)
                url_label = png.stem.replace("_", "/").replace("-", ".")
                cell = Table(
                    [[img], [Paragraph(url_label[:60], s["small"])]],
                    colWidths=[IMG_W],
                )
                cell.setStyle(TableStyle([
                    ("BACKGROUND",    (0, 0), (-1, -1), _rl(P["bg_card"])),
                    ("BOX",           (0, 0), (-1, -1), 0.4, _rl(P["border"])),
                    ("TOPPADDING",    (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("LEFTPADDING",   (0, 0), (-1, -1), 3),
                    ("RIGHTPADDING",  (0, 0), (-1, -1), 3),
                    ("ALIGN",         (0, 1), (0, 1),   "CENTER"),
                ]))
                row_cells.append(cell)
            except Exception:  # noqa: BLE001
                pass
        if row_cells:
            while len(row_cells) < 2:
                row_cells.append(Spacer(IMG_W, IMG_H))
            grid = Table([row_cells],
                         colWidths=[IMG_W + 0.15 * cm, IMG_W + 0.15 * cm])
            grid.setStyle(TableStyle([
                ("LEFTPADDING",   (0, 0), (-1, -1), 0),
                ("RIGHTPADDING",  (0, 0), (-1, -1), 3),
                ("TOPPADDING",    (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            elements.append(grid)

    if len(png_paths) > 16:
        elements.append(Paragraph(
            f"... e mais {len(png_paths) - 16} screenshots em reports/screenshots/",
            s["small"],
        ))
    return elements


# ══════════════════════════════════════════════════════════════════════════════
# MAIN CLASS
# ══════════════════════════════════════════════════════════════════════════════

class PDFReport:
    """
    Gera o relatório PDF ultra-premium do NexusRecon v5.0.

    Uso:
        report   = PDFReport(out_dir, target, results, png_screenshots)
        pdf_path = report.generate()
    """

    MAX_FINDINGS = 60

    def __init__(
        self,
        out_dir:      Path,
        target:       str,
        results:      dict,
        screenshot_paths: list[Path] | None = None,
    ) -> None:
        self.out_dir  = out_dir
        self.target   = target
        self.results  = results
        self.ss_paths = screenshot_paths or []
        self.assets   = out_dir / "pdf_assets"
        self.assets.mkdir(parents=True, exist_ok=True)

        self.findings = parse_nuclei(out_dir / "findings.txt")
        self.grouped  = group_by_severity(self.findings)
        self.takeovers_list = parse_nuclei(out_dir / "takeover.txt")

    def _risk(self) -> str:
        if self.grouped.get("CRITICAL"): return "CRITICAL"
        if self.grouped.get("HIGH"):     return "HIGH"
        if self.grouped.get("MEDIUM") or self.results.get("takeovers", 0) > 0:
            return "MEDIUM"
        if self.grouped.get("LOW"):      return "LOW"
        return "INFO"

    def generate(self) -> Path:
        if not HAS_RL:
            raise ReportError("reportlab não instalado. Execute: pip install reportlab")

        pdf_path = self.out_dir / f"report_{self.target}.pdf"
        s        = _styles()

        doc = BaseDocTemplate(
            str(pdf_path),
            pagesize=A4,
            leftMargin=ML, rightMargin=MR,
            topMargin=MT + 0.55 * cm, bottomMargin=MB,
            title=f"NexusRecon v5.0 — {self.target}",
            author="NexusRecon v5.0",
        )
        doc._target = self.target  # type: ignore[attr-defined]

        frame = Frame(ML, MB, CW, PAGE_H - MT - MB - 0.55 * cm,
                      leftPadding=0, rightPadding=0,
                      topPadding=0, bottomPadding=0)
        doc.addPageTemplates([PageTemplate(
            id="main", frames=[frame], onPage=_draw_page
        )])

        doc.build(self._story(s))
        log.info("Relatório PDF gerado: %s", pdf_path)
        return pdf_path

    def _story(self, s: dict) -> list:
        story: list = []
        story += self._cover(s)
        story += self._metrics(s)
        story += self._pipeline(s)
        if self.findings:
            story += self._findings_section(s)
        if self.takeovers_list:
            story += self._takeover_section(s)
        story += self._roadmap(s)
        story += _screenshots_grid(self.ss_paths, s)
        story += self._disclaimer(s)
        return story

    # ── Cover ─────────────────────────────────────────────────────────────────

    def _cover(self, s: dict) -> list:
        r = self.results
        return [
            _CoverBanner(
                self.target, r.get("mode", "normal"),
                datetime.now().strftime("%Y-%m-%d %H:%M"),
                self._risk(), r.get("findings", 0), r.get("takeovers", 0),
            ),
            _sp(0.45),
            _info_grid([
                ("Target",     self.target),
                ("Scan Mode",  r.get("mode", "normal").upper()),
                ("Date",       datetime.now().strftime("%d %b %Y — %H:%M")),
                ("Duration",   f"{r.get('duration_s', 0)}s"),
                ("Threads",    str(r.get("threads",     "—"))),
                ("Rate Limit", f"{r.get('rate_limit',  '—')}/s"),
            ], s, cols=3),
            _sp(0.3),
            _objective_box(self.target, s),
        ]

    # ── Metrics ───────────────────────────────────────────────────────────────

    def _metrics(self, s: dict) -> list:
        r     = self.results
        story = [_sp(0.5), _SectionHeader("Metrics Dashboard"), _sp(0.22)]

        story.append(_card_row([
            ("Subdomains",  f"{r.get('subdomains',  0):,}", P["accent"],    "discovered"),
            ("Permuted",    f"{r.get('permuted',    0):,}", P["accent_dim"],"after perm."),
            ("Alive Hosts", f"{r.get('alive',       0):,}", P["success"],   "HTTP(S) active"),
            ("URLs",        f"{r.get('urls',        0):,}", P["text_sec"],  "crawled"),
            ("Dir Paths",   f"{r.get('dirbrute',    0):,}", P["text_sec"],  "brute force"),
        ]))
        story.append(_sp(0.16))
        story.append(_card_row([
            ("Findings",    f"{r.get('findings',    0):,}", P["red"],    "vulnerabilities"),
            ("Critical",    f"{len(self.grouped.get('CRITICAL', []))}", P["red"],    "severity"),
            ("High",        f"{len(self.grouped.get('HIGH',     []))}", P["orange"], "severity"),
            ("Takeovers",   f"{r.get('takeovers',   0):,}", P["orange"], "suspected"),
            ("Screenshots", f"{r.get('screenshots', 0):,}", P["blue"],   "captured"),
        ]))
        story.append(_sp(0.3))

        donut = chart_donut(self.findings)
        bar   = chart_metrics(r)
        tl    = chart_pipeline(r)

        if donut and bar:
            story.append(Table(
                [[Image(donut, width=7.0*cm, height=6.2*cm),
                  Image(bar,   width=9.6*cm, height=5.8*cm)]],
                colWidths=[7.4*cm, 10.0*cm],
                style=TableStyle([
                    ("VALIGN",        (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING",   (0, 0), (-1, -1), 2),
                    ("RIGHTPADDING",  (0, 0), (-1, -1), 2),
                    ("TOPPADDING",    (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ]),
            ))
            story.append(_sp(0.2))
        if tl:
            story.append(Image(tl, width=CW, height=2.4*cm))
        return story

    # ── Pipeline ──────────────────────────────────────────────────────────────

    def _pipeline(self, s: dict) -> list:
        return [
            _sp(0.42),
            _SectionHeader("Recon Pipeline Summary"),
            _sp(0.18),
            _pipeline_table(self.results, s),
        ]

    # ── Findings ──────────────────────────────────────────────────────────────

    def _findings_section(self, s: dict) -> list:
        story = [
            _sp(0.42),
            _SectionHeader(f"Vulnerability Findings  ({len(self.findings)} total)"),
            _sp(0.18),
            _findings_summary(self.grouped, s),
            _sp(0.25),
        ]
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            grp = self.grouped.get(sev, [])
            if not grp:
                continue
            story.append(KeepTogether([
                _sev_header(sev, len(grp)),
                _findings_detail(grp, s, self.MAX_FINDINGS),
                _sp(0.18),
            ]))
        return story

    # ── Takeover ──────────────────────────────────────────────────────────────

    def _takeover_section(self, s: dict) -> list:
        rows = [[Paragraph(h, s["th"]) for h in
                 ["SUBDOMAIN / HOST", "TEMPLATE", "STATUS"]]]
        for f in self.takeovers_list[:30]:
            url = f["url"][:60] + "…" if len(f["url"]) > 60 else f["url"]
            rows.append([
                Paragraph(url, s["td_mono"]),
                Paragraph(f["template"][:54], s["td"]),
                Paragraph("VULNERABLE", _ps(
                    "TkSt", fontSize=6.5, fontName="Helvetica-Bold",
                    textColor=_rl(P["red"]),
                )),
            ])
        ts = _base_ts()
        ts.append(("TEXTCOLOR", (2, 1), (2, -1), _rl(P["red"])))
        t = Table(rows, colWidths=[CW * 0.48, CW * 0.37, CW * 0.15])
        t.setStyle(TableStyle(ts))
        return [
            _sp(0.42),
            _SectionHeader(f"Subdomain Takeover Suspects  ({len(self.takeovers_list)})"),
            _sp(0.15),
            _warning_box(
                "The following subdomains indicate possible takeover. "
                "Manual verification required before escalation.", P["red"], s,
            ),
            _sp(0.15),
            t,
        ]

    # ── Roadmap ───────────────────────────────────────────────────────────────

    def _roadmap(self, s: dict) -> list:
        cw = CW / 2 - 0.15 * cm
        immediate = [
            ("1", P["red"],    "Validate takeover suspects",
             "Confirm CNAME targets are unclaimed before reporting."),
            ("2", P["red"],    "Rotate exposed secrets",
             "Invalidate any keys or tokens discovered immediately."),
            ("3", P["orange"], "Patch default credentials",
             "Enforce strong auth on all admin panels detected."),
            ("4", P["orange"], "Restrict internal endpoints",
             "Firewall /metrics, /actuator, /config-dump exposure."),
        ]
        followup = [
            ("1", P["accent"], "Recursive DNS brute-force",
             "Expand to level-3 subdomains identified in this run."),
            ("2", P["accent"], "Port scan",
             "Run naabu against alive hosts for non-standard ports."),
            ("3", P["blue"],   "JS secret mining",
             "Analyze static assets with trufflehog / secretlint."),
            ("4", P["blue"],   "Authenticated scan",
             "Re-run Nuclei with session cookies (post-auth vulns)."),
        ]
        two_col = Table(
            [[
                _roadmap_col(immediate, "IMMEDIATE ACTIONS", P["red"],    cw),
                _roadmap_col(followup,  "FOLLOW-UP RECON",   P["accent"], cw),
            ]],
            colWidths=[cw + 0.15*cm, cw + 0.15*cm],
            style=TableStyle([
                ("LEFTPADDING",   (0, 0), (-1, -1), 0),
                ("RIGHTPADDING",  (0, 0), (0, -1),  6),
                ("RIGHTPADDING",  (1, 0), (1, -1),  0),
                ("TOPPADDING",    (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ]),
        )
        return [_sp(0.42), _SectionHeader("Strategic Roadmap"), _sp(0.18), two_col]

    # ── Disclaimer ────────────────────────────────────────────────────────────

    def _disclaimer(self, s: dict) -> list:
        return [
            _sp(0.5),
            _hr(P["border"], 0.3),
            _sp(0.1),
            Paragraph(
                "<b>DISCLAIMER —</b> "
                "This report was generated automatically by NexusRecon v5.0 "
                "for use within an authorized security engagement or bug bounty program. "
                "Unauthorized use against systems outside the defined scope is strictly "
                "prohibited and may constitute a criminal offense under applicable law "
                "(LGPD, CFAA, Computer Misuse Act, NIS2 Directive). "
                "The operator assumes full responsibility for lawful and ethical use.",
                s["disc"],
            ),
        ]
