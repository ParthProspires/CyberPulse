"""
Enterprise Exposure Command Center hero visualization powered 100% by live MySQL metrics.

Every visual element (source connectors, rotating orbital tick ring, glowing center KPI,
crimson/royal-blue ribbons, and stacked live metric cards) lives inside a single unified
SVG viewBox so alignment stays mathematically locked across all desktop screen widths.
"""

from __future__ import annotations

import html
import math
from datetime import datetime

import streamlit as st


def _compact_number(value: int) -> str:
    """Format large counts like 6.0K / 23.7K while keeping small numbers exact."""
    n = int(value)
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return f"{n:,}"


def _pct_share(part: int, total: int) -> str:
    if total <= 0:
        return "0.0%"
    return f"{(part / total) * 100:.1f}%"


def _build_tick_marks(cx: float, cy: float, r_inner: float, r_outer: float, count: int = 120) -> str:
    """Generate SVG radial tick marks around the central radar ring."""
    lines = []
    for i in range(count):
        angle = (2 * math.pi * i) / count
        x1 = cx + r_inner * math.cos(angle)
        y1 = cy + r_inner * math.sin(angle)
        outer = r_outer + (4.5 if i % 10 == 0 else 0.0)
        x2 = cx + outer * math.cos(angle)
        y2 = cy + outer * math.sin(angle)
        opacity = 0.36 if i % 10 == 0 else 0.16
        lines.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="#7aa2ff" stroke-opacity="{opacity}" stroke-width="1.2"/>'
        )
    return "\n".join(lines)


def _svg_card(
    x: float,
    y: float,
    w: float,
    h: float,
    value_text: str,
    label_text: str,
    badge_text: str,
    badge_color: str,
    is_critical: bool = False,
) -> str:
    """Build a crisp rounded dark-glass metric card inside SVG."""
    fill = "url(#critCardGrad)" if is_critical else "url(#darkCardGrad)"
    stroke = "rgba(239, 68, 68, 0.45)" if is_critical else "rgba(114, 134, 194, 0.30)"
    val_y = y + (h * 0.47)
    lbl_y = y + (h * 0.79)
    badge_y = y + (h * 0.46)
    return f"""
    <g>
      <rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" ry="12"
            fill="{fill}" stroke="{stroke}" stroke-width="1"/>
      <text x="{x + 15}" y="{val_y:.1f}" class="card-num">{html.escape(value_text)}</text>
      <text x="{x + 15}" y="{lbl_y:.1f}" class="card-lbl">{html.escape(label_text)}</text>
      <text x="{x + w - 15}" y="{badge_y:.1f}" text-anchor="end"
            fill="{badge_color}" class="card-badge">{html.escape(badge_text)}</text>
    </g>
    """


def render_command_center_hero(snapshot: dict) -> None:
    """Render the live unified-SVG Command Center hero panel from MySQL snapshot data."""
    total_cves = int(snapshot["total_cves"])
    kev_total = int(snapshot["kev_total"])
    kev_ransom = int(snapshot["kev_ransomware"])
    epss_scored = int(snapshot["epss_scored"])
    epss_high = int(snapshot["epss_high"])
    epss_elevated = int(snapshot["epss_elevated"])
    cpe_count = int(snapshot["cpe_count"])
    org_assets = int(snapshot["org_assets"])
    total_matches = int(snapshot["total_matches"])
    missing_cvss = int(snapshot["missing_cvss"])

    sev = snapshot["severity"]
    sev_critical = int(sev.get("CRITICAL", 0))
    sev_high = int(sev.get("HIGH", 0))
    sev_medium = int(sev.get("MEDIUM", 0))
    sev_low = int(sev.get("LOW", 0))
    sev_scored = sev_critical + sev_high + sev_medium + sev_low

    matches = snapshot["matches"]
    confirmed_m = int(matches.get("confirmed", 0))
    possible_m = int(matches.get("possible", 0))
    unmatched_assets = int(snapshot["unmatched_assets"])

    # 9 real live-queried source & coverage signals
    sources = [
        ("NIST NVD CVEs", total_cves),
        ("CISA KEV Catalog", kev_total),
        ("FIRST EPSS Scored", epss_scored),
        ("Ransomware KEV", kev_ransom),
        ("EPSS >= 50% (High)", epss_high),
        ("EPSS >= 10% (Elevated)", epss_elevated),
        ("CPE Criteria Indexed", cpe_count),
        ("Organization Assets", org_assets),
        ("Asset Match Records", total_matches),
    ]

    cx, cy = 588, 246
    left_label_x = 276
    left_dot_x = 294
    ring_left_x = 468
    y_positions = [64 + i * 46 for i in range(len(sources))]
    target_ys = [182 + i * 16 for i in range(len(sources))]

    source_paths_svg = []
    source_rows_svg = []
    for (label, count), y_start, y_end in zip(sources, y_positions, target_ys):
        path_d = f"M {left_dot_x} {y_start} C 374 {y_start}, 398 {y_end}, {ring_left_x} {y_end}"
        source_paths_svg.append(
            f'<path d="{path_d}" fill="none" stroke="url(#leftLineGrad)" '
            f'stroke-width="1.35" stroke-opacity="0.72"/>'
        )
        source_rows_svg.append(
            f"""
            <g>
              <text x="30" y="{y_start + 4}" text-anchor="start" class="src-val">{html.escape(_compact_number(count))}</text>
              <text x="{left_label_x}" y="{y_start + 4}" text-anchor="end" class="src-label">{html.escape(label)}</text>
              <circle cx="{left_dot_x}" cy="{y_start}" r="4.6" fill="#070d24" stroke="#4f8dff" stroke-width="1.6"/>
              <circle cx="{left_dot_x}" cy="{y_start}" r="1.8" fill="#93c5fd"/>
            </g>
            """
        )

    ticks_svg = _build_tick_marks(cx, cy, 138, 162, count=120)

    # Ribbons locked to the vertical midpoints of the top & bottom card panels
    red_ribbon_d = (
        "M 702 204 C 794 204, 816 128, 916 128 "
        "L 916 160 C 830 160, 810 236, 702 236 Z"
    )
    blue_ribbon_d = (
        "M 702 258 C 794 258, 816 372, 916 372 "
        "L 916 404 C 830 404, 810 290, 702 290 Z"
    )

    # Right stacked glass cards inside the exact same SVG coordinate space
    card_x, card_w = 918, 250
    top_cards_svg = "\n".join(
        [
            _svg_card(card_x, 42, card_w, 46, f"{sev_critical:,}", "Critical", _pct_share(sev_critical, total_cves), "#f87171", is_critical=True),
            _svg_card(card_x, 95, card_w, 46, f"{sev_high:,}", "High", _pct_share(sev_high, total_cves), "#fb923c"),
            _svg_card(card_x, 148, card_w, 46, f"{sev_medium:,}", "Medium", _pct_share(sev_medium, total_cves), "#facc15"),
            _svg_card(card_x, 201, card_w, 46, f"{sev_low:,}", "Low", _pct_share(sev_low, total_cves), "#38bdf8"),
        ]
    )
    bottom_cards_svg = "\n".join(
        [
            _svg_card(card_x, 304, card_w, 50, f"{confirmed_m:,}", "Confirmed Matches", "Active", "#f87171"),
            _svg_card(card_x, 362, card_w, 50, f"{possible_m:,}", "Under Review", "Pending", "#60a5fa"),
            _svg_card(card_x, 420, card_w, 50, f"{unmatched_assets:,}", "Unmatched Assets", "Verify", "#94a3b8"),
        ]
    )

    center_big = html.escape(_compact_number(total_cves))
    center_exact = html.escape(f"{total_cves:,} Unique CVEs")
    kev_badge = html.escape(f"KEV {kev_total:,}")
    missing_label = html.escape(f"Missing CVSS: {missing_cvss:,}")
    synced_ts = html.escape(datetime.now().strftime("%H:%M:%S"))
    epss_date = html.escape(snapshot["latest_epss_date"])
    demo_tag = " · Demo Inventory" if snapshot.get("demo_org_active") else ""

    html_doc = f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8" />
      <link rel="preconnect" href="https://fonts.googleapis.com">
      <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
      <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
          background: transparent;
          font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
          color: #f1f5f9;
          overflow: hidden;
        }}
        .hero-frame {{
          position: relative;
          width: 100%;
          height: 536px;
          border-radius: 22px;
          background:
            radial-gradient(circle at 49% 54%, rgba(29, 78, 216, 0.22) 0%, rgba(11, 17, 42, 0.65) 38%, rgba(6, 9, 24, 0.96) 72%),
            radial-gradient(circle at 86% 24%, rgba(185, 28, 28, 0.14), transparent 34%),
            radial-gradient(circle at 86% 80%, rgba(37, 99, 235, 0.14), transparent 34%),
            #070a1a;
          border: 1px solid #1d284d;
          box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(148, 163, 184, 0.08);
          overflow: hidden;
        }}
        .dot-grid {{
          position: absolute;
          inset: 0;
          background-image: radial-gradient(rgba(148, 163, 184, 0.09) 1px, transparent 1px);
          background-size: 20px 20px;
          mask-image: radial-gradient(circle at 50% 54%, rgba(0,0,0,0.9), rgba(0,0,0,0.16) 78%);
          pointer-events: none;
        }}
        .hero-header {{
          position: absolute;
          top: 18px;
          left: 28px;
          right: 28px;
          display: flex;
          align-items: center;
          justify-content: space-between;
          z-index: 4;
        }}
        .hero-title {{
          font-size: 22px;
          font-weight: 400;
          letter-spacing: -0.015em;
          color: #f8fafc;
        }}
        .hero-meta {{
          display: flex;
          align-items: center;
          gap: 10px;
          font-size: 11.5px;
          color: #8b98b8;
        }}
        .live-pill {{
          display: inline-flex;
          align-items: center;
          gap: 6px;
          padding: 4px 11px;
          border-radius: 999px;
          background: rgba(15, 23, 52, 0.85);
          border: 1px solid rgba(59, 130, 246, 0.35);
          color: #cbd5e1;
          font-weight: 500;
        }}
        .dot {{
          width: 6.5px;
          height: 6.5px;
          border-radius: 50%;
          background: #34d399;
          box-shadow: 0 0 8px #34d399;
          animation: pulse 2.2s ease-in-out infinite;
        }}
        @keyframes pulse {{
          0%, 100% {{ opacity: 1; transform: scale(1); }}
          50% {{ opacity: 0.45; transform: scale(0.85); }}
        }}
        @keyframes spinSlow {{
          from {{ transform: rotate(0deg); }}
          to {{ transform: rotate(360deg); }}
        }}
        .ticks-rotator {{
          transform-origin: {cx}px {cy}px;
          animation: spinSlow 95s linear infinite;
        }}
        .svg-layer {{
          position: absolute;
          top: 44px;
          left: 0;
          width: 100%;
          height: 486px;
          z-index: 2;
        }}
        .col-heading {{
          font-size: 13.5px;
          font-weight: 500;
          fill: #e2e8f0;
          letter-spacing: 0.015em;
        }}
        .col-count {{
          font-size: 12.5px;
          font-weight: 400;
          fill: #8b98b8;
        }}
        .src-label {{
          font-size: 12.2px;
          fill: #94a3c4;
          font-weight: 400;
        }}
        .src-val {{
          font-size: 11.4px;
          fill: #60a5fa;
          font-weight: 600;
        }}
        .center-big {{
          font-size: 52px;
          font-weight: 400;
          fill: #f8fafc;
          letter-spacing: -0.025em;
        }}
        .center-sub {{
          font-size: 12.5px;
          fill: #cbd5e1;
          font-weight: 400;
        }}
        .center-caption {{
          font-size: 10.6px;
          fill: #64748b;
        }}
        .pill-text {{
          font-size: 10.8px;
          fill: #34d399;
          font-weight: 600;
        }}
        .card-num {{
          font-size: 17.5px;
          font-weight: 500;
          fill: #f8fafc;
        }}
        .card-lbl {{
          font-size: 10.8px;
          font-weight: 400;
          fill: #94a3b8;
        }}
        .card-badge {{
          font-size: 11px;
          font-weight: 500;
        }}
      </style>
    </head>
    <body>
      <div class="hero-frame">
        <div class="dot-grid"></div>

        <div class="hero-header">
          <div class="hero-title">Exposure Command Center</div>
          <div class="hero-meta">
            <span>EPSS Snapshot: {epss_date}{demo_tag}</span>
            <span class="live-pill"><span class="dot"></span> LIVE · {synced_ts}</span>
          </div>
        </div>

        <svg class="svg-layer" viewBox="0 0 1200 490" preserveAspectRatio="xMidYMid meet">
          <defs>
            <linearGradient id="leftLineGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.95"/>
              <stop offset="65%" stop-color="#1d4ed8" stop-opacity="0.55"/>
              <stop offset="100%" stop-color="#60a5fa" stop-opacity="0.9"/>
            </linearGradient>

            <linearGradient id="redRibbonGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stop-color="#991b1b" stop-opacity="0.06"/>
              <stop offset="40%" stop-color="#b91c1c" stop-opacity="0.52"/>
              <stop offset="100%" stop-color="#ef4444" stop-opacity="0.92"/>
            </linearGradient>

            <linearGradient id="blueRibbonGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stop-color="#1e3a8a" stop-opacity="0.08"/>
              <stop offset="40%" stop-color="#1d4ed8" stop-opacity="0.58"/>
              <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.95"/>
            </linearGradient>

            <linearGradient id="darkCardGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#101630" stop-opacity="0.94"/>
              <stop offset="100%" stop-color="#090d20" stop-opacity="0.96"/>
            </linearGradient>

            <linearGradient id="critCardGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#3a101c" stop-opacity="0.72"/>
              <stop offset="100%" stop-color="#0c0e20" stop-opacity="0.96"/>
            </linearGradient>

            <radialGradient id="coreGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stop-color="#1d4ed8" stop-opacity="0.22"/>
              <stop offset="55%" stop-color="#0d1b4d" stop-opacity="0.32"/>
              <stop offset="86%" stop-color="#2563eb" stop-opacity="0.26"/>
              <stop offset="100%" stop-color="#070a1a" stop-opacity="0"/>
            </radialGradient>

            <filter id="ringBlur" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="5" result="blur"/>
              <feMerge>
                <feMergeNode in="blur"/>
                <feMergeNode in="SourceGraphic"/>
              </feMerge>
            </filter>
          </defs>

          <!-- Left column heading -->
          <text x="{left_label_x}" y="32" text-anchor="end" class="col-heading">Sources</text>

          <!-- Curved bezier connectors -->
          {''.join(source_paths_svg)}

          <!-- Source rows (live values + labels + glowing dots) -->
          {''.join(source_rows_svg)}

          <!-- Right output ribbons -->
          <path d="{red_ribbon_d}" fill="url(#redRibbonGrad)"/>
          <path d="{blue_ribbon_d}" fill="url(#blueRibbonGrad)"/>

          <!-- Ambient core glow -->
          <circle cx="{cx}" cy="{cy}" r="178" fill="url(#coreGlow)"/>
          <circle cx="{cx}" cy="{cy}" r="134" fill="none" stroke="#3b82f6" stroke-opacity="0.18" stroke-width="1"/>

          <!-- Slowly rotating radial ticks -->
          <g class="ticks-rotator">
            {ticks_svg}
          </g>

          <!-- Main glowing electric blue orbital rings -->
          <circle cx="{cx}" cy="{cy}" r="114" fill="rgba(7, 13, 38, 0.78)" stroke="#3b82f6" stroke-width="2.4" filter="url(#ringBlur)"/>
          <circle cx="{cx}" cy="{cy}" r="103" fill="none" stroke="#60a5fa" stroke-opacity="0.35" stroke-width="1"/>
          <circle cx="{cx}" cy="{cy}" r="84" fill="none" stroke="#1e40af" stroke-opacity="0.50" stroke-width="1.2"/>

          <!-- Mathematically locked center KPI -->
          <rect x="{cx - 46}" y="{cy - 68}" width="92" height="22" rx="11"
                fill="rgba(16, 185, 129, 0.14)" stroke="rgba(52, 211, 153, 0.35)" stroke-width="1"/>
          <text x="{cx}" y="{cy - 53}" text-anchor="middle" class="pill-text">{kev_badge}</text>
          <text x="{cx}" y="{cy + 4}" text-anchor="middle" class="center-big">{center_big}</text>
          <text x="{cx}" y="{cy + 32}" text-anchor="middle" class="center-sub">{center_exact}</text>
          <text x="{cx}" y="{cy + 52}" text-anchor="middle" class="center-caption">{missing_label}</text>

          <!-- Top right group: Severity Conditions -->
          <circle cx="{card_x + 7}" cy="24" r="5" fill="#ef4444"/>
          <text x="{card_x + 19}" y="28" class="col-heading">Severity Conditions <tspan class="col-count">({sev_scored:,})</tspan></text>
          {top_cards_svg}

          <!-- Bottom right group: Asset Triage -->
          <circle cx="{card_x + 7}" cy="286" r="5" fill="#3b82f6"/>
          <text x="{card_x + 19}" y="290" class="col-heading">Asset Triage <tspan class="col-count">({org_assets:,} Assets)</tspan></text>
          {bottom_cards_svg}
        </svg>
      </div>
    </body>
    </html>
    """

    st.iframe(html_doc, height=546)
