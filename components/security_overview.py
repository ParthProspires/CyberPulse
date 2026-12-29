"""
Security Overview bento-grid dashboard page powered 100% by real MySQL intelligence.

Mirrors the sleek dark SOC/Threat-Intel executive bento layout while strictly honoring
academic honesty:
  - No fake geographical attack map (replaced with real CISA KEV vendor concentration).
  - No fake alerts, IPs, MTTR, or 'vs yesterday' percentages.
  - No fake AI findings (insights are computed directly from live SQL counts).
  - Pipeline diagram displays real row counts across ETL stages.
"""

from __future__ import annotations

import html

import plotly.graph_objects as go
import streamlit as st


def _inject_overview_styles() -> None:
    """Apply dark bento-card styles scoped cleanly for the Security Overview page."""
    st.markdown(
        """
        <style>
        .so-kpi-grid {
            display: grid;
            grid-template-columns: repeat(6, minmax(0, 1fr));
            gap: 12px;
            margin-bottom: 14px;
        }
        @media (max-width: 1200px) {
            .so-kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
        }
        .so-kpi {
            background: linear-gradient(180deg, #0e1526 0%, #090e1c 100%);
            border: 1px solid #1c2740;
            border-radius: 12px;
            padding: 13px 15px;
            box-shadow: inset 0 1px 0 rgba(255,255,255,0.03);
        }
        .so-kpi-label {
            font-size: 0.74rem;
            color: #8b98b8;
            font-weight: 500;
            margin-bottom: 6px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .so-kpi-row {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            gap: 8px;
        }
        .so-kpi-val {
            font-size: 1.65rem;
            font-weight: 600;
            line-height: 1.1;
            letter-spacing: -0.02em;
            font-variant-numeric: tabular-nums;
        }
        .so-kpi-sub {
            font-size: 0.69rem;
            color: #64748b;
            white-space: nowrap;
        }
        .so-card {
            background: linear-gradient(180deg, #0d1424 0%, #090e1c 100%);
            border: 1px solid #1c2740;
            border-radius: 12px;
            padding: 14px 16px;
            margin-bottom: 14px;
            box-shadow: inset 0 1px 0 rgba(255,255,255,0.025);
        }
        .so-card-hdr {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 10px;
        }
        .so-card-title {
            font-size: 0.88rem;
            font-weight: 600;
            color: #e2e8f0;
            letter-spacing: 0.01em;
        }
        .so-card-tag {
            font-size: 0.69rem;
            color: #60a5fa;
            background: rgba(59, 130, 246, 0.12);
            border: 1px solid rgba(59, 130, 246, 0.28);
            padding: 2px 8px;
            border-radius: 999px;
        }
        .so-feed-item {
            padding: 9px 10px;
            border-radius: 9px;
            background: rgba(15, 23, 42, 0.62);
            border: 1px solid #19243d;
            margin-bottom: 7px;
        }
        .so-feed-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
        }
        .so-feed-title {
            font-size: 0.80rem;
            font-weight: 600;
            color: #f1f5f9;
            display: flex;
            align-items: center;
            gap: 7px;
        }
        .so-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            display: inline-block;
            flex-shrink: 0;
        }
        .so-feed-meta {
            font-size: 0.71rem;
            color: #8b98b8;
            margin-top: 3px;
            line-height: 1.3;
        }
        .so-pill {
            font-size: 0.64rem;
            font-weight: 600;
            padding: 2px 7px;
            border-radius: 999px;
            letter-spacing: 0.03em;
            white-space: nowrap;
        }
        .pill-crit { background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.35); }
        .pill-high { background: rgba(249, 115, 22, 0.16); color: #fb923c; border: 1px solid rgba(249, 115, 22, 0.35); }
        .pill-med  { background: rgba(234, 179, 8, 0.15);  color: #facc15; border: 1px solid rgba(234, 179, 8, 0.32); }
        .pill-low  { background: rgba(56, 189, 248, 0.15); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.32); }
        .pill-info { background: rgba(99, 102, 241, 0.16); color: #a5b4fc; border: 1px solid rgba(99, 102, 241, 0.35); }
        .so-insight {
            padding: 9px 11px;
            border-radius: 9px;
            background: rgba(16, 23, 44, 0.72);
            border-left: 3px solid #3b82f6;
            margin-bottom: 8px;
        }
        .so-insight.warn { border-left-color: #f97316; }
        .so-insight.crit { border-left-color: #ef4444; }
        .so-insight-t {
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 0.78rem;
            font-weight: 600;
            color: #e2e8f0;
        }
        .so-insight-b {
            font-size: 0.71rem;
            color: #94a3b8;
            margin-top: 3px;
            line-height: 1.35;
        }
        .so-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.75rem;
        }
        .so-table th {
            text-align: left;
            color: #64748b;
            font-weight: 500;
            padding: 6px 8px;
            border-bottom: 1px solid #1e293b;
            white-space: nowrap;
        }
        .so-table td {
            color: #cbd5e1;
            padding: 7px 8px;
            border-bottom: 1px solid rgba(30, 41, 59, 0.65);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 180px;
        }
        .so-table tr:last-child td { border-bottom: none; }
        .so-mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #7dd3fc; }
        .so-legend {
            display: flex;
            flex-direction: column;
            gap: 7px;
            padding-top: 12px;
        }
        .so-leg-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 0.76rem;
            color: #cbd5e1;
        }
        .so-leg-left { display: flex; align-items: center; gap: 7px; }
        .so-leg-val { color: #94a3b8; font-variant-numeric: tabular-nums; }
        .so-pipe {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 6px;
            padding: 12px 6px 6px 6px;
            overflow-x: auto;
        }
        .so-stage {
            display: flex;
            flex-direction: column;
            align-items: center;
            min-width: 82px;
            text-align: center;
        }
        .so-stage-ring {
            width: 48px;
            height: 48px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.78rem;
            font-weight: 700;
            color: #f8fafc;
            background: #0d152a;
            margin-bottom: 7px;
        }
        .so-stage-lbl {
            font-size: 0.72rem;
            font-weight: 600;
            color: #e2e8f0;
        }
        .so-stage-sub {
            font-size: 0.65rem;
            color: #64748b;
        }
        .so-arrow {
            color: #334155;
            font-size: 1.05rem;
            margin-top: -22px;
            flex-shrink: 0;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _compact(n: int) -> str:
    n = int(n)
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return f"{n:,}"


def _sev_pill(sev: str) -> str:
    s = (sev or "UNSPECIFIED").upper()
    if s == "CRITICAL":
        return '<span class="so-pill pill-crit">CRITICAL</span>'
    if s == "HIGH":
        return '<span class="so-pill pill-high">HIGH</span>'
    if s == "MEDIUM":
        return '<span class="so-pill pill-med">MEDIUM</span>'
    if s == "LOW":
        return '<span class="so-pill pill-low">LOW</span>'
    return '<span class="so-pill pill-info">UNSCORED</span>'


def _sev_color(sev: str) -> str:
    return {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#38bdf8",
    }.get((sev or "").upper(), "#64748b")


def _donut_figure(labels: list[str], values: list[int], colors: list[str], center_num: str, center_sub: str, height: int = 215) -> go.Figure:
    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.68,
                marker=dict(colors=colors, line=dict(color="#090e1c", width=2)),
                textinfo="none",
                hovertemplate="<b>%{label}</b><br>%{value:,} (%{percent})<extra></extra>",
                sort=False,
            )
        ]
    )
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        showlegend=False,
        margin=dict(t=6, b=6, l=6, r=6),
        height=height,
        annotations=[
            dict(
                text=f"<b>{center_num}</b><br><span style='font-size:10px;color:#8b98b8'>{center_sub}</span>",
                x=0.5,
                y=0.5,
                font=dict(size=18, color="#f8fafc", family="Inter"),
                showarrow=False,
            )
        ],
    )
    return fig


def render_security_overview(data: dict) -> None:
    """Render the complete real-data Security Overview bento dashboard."""
    _inject_overview_styles()

    snap = data["snapshot"]
    sev = snap["severity"]
    total_cves = int(snap["total_cves"])
    crit_cves = int(sev.get("CRITICAL", 0))
    high_cves = int(sev.get("HIGH", 0))
    med_cves = int(sev.get("MEDIUM", 0))
    low_cves = int(sev.get("LOW", 0))
    unspec_cves = int(sev.get("UNSPECIFIED", 0))
    kev_total = int(snap["kev_total"])
    kev_ransom = int(snap["kev_ransomware"])
    epss_high = int(snap["epss_high"])
    org_assets = int(snap["org_assets"])
    confirmed_m = int(snap["matches"]["confirmed"])
    possible_m = int(snap["matches"]["possible"])
    unmatched_assets = int(snap["unmatched_assets"])
    demo_note = " · Demo" if snap.get("demo_org_active") else ""

    # ---- Top Row: 6 KPI Cards ----
    st.markdown(
        f"""
        <div class="so-kpi-grid">
          <div class="so-kpi">
            <div class="so-kpi-label">Total Vulnerabilities</div>
            <div class="so-kpi-row">
              <div class="so-kpi-val" style="color:#f87171;">{total_cves:,}</div>
              <div class="so-kpi-sub">NVD tracked</div>
            </div>
          </div>
          <div class="so-kpi">
            <div class="so-kpi-label">Critical CVEs</div>
            <div class="so-kpi-row">
              <div class="so-kpi-val" style="color:#ef4444;">{crit_cves:,}</div>
              <div class="so-kpi-sub">CVSS &ge; 9.0</div>
            </div>
          </div>
          <div class="so-kpi">
            <div class="so-kpi-label">High Severity</div>
            <div class="so-kpi-row">
              <div class="so-kpi-val" style="color:#f59e0b;">{high_cves:,}</div>
              <div class="so-kpi-sub">CVSS 7.0–8.9</div>
            </div>
          </div>
          <div class="so-kpi">
            <div class="so-kpi-label">CISA KEV Listed</div>
            <div class="so-kpi-row">
              <div class="so-kpi-val" style="color:#a78bfa;">{kev_total:,}</div>
              <div class="so-kpi-sub">Known exploited</div>
            </div>
          </div>
          <div class="so-kpi">
            <div class="so-kpi-label">Ransomware KEV</div>
            <div class="so-kpi-row">
              <div class="so-kpi-val" style="color:#38bdf8;">{kev_ransom:,}</div>
              <div class="so-kpi-sub">Campaign: Known</div>
            </div>
          </div>
          <div class="so-kpi">
            <div class="so-kpi-label">Matches Under Review</div>
            <div class="so-kpi-row">
              <div class="so-kpi-val" style="color:#fbbf24;">{possible_m + confirmed_m:,}</div>
              <div class="so-kpi-sub">{org_assets} assets{demo_note}</div>
            </div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # ---- Row 2: 3 Bento Columns (28% / 44% / 28%) ----
    col_l, col_c, col_r = st.columns([1.08, 1.72, 1.12], gap="medium")

    # LEFT COLUMN: Severity Donut + KEV Trend Area Chart
    with col_l:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">CVEs by Severity</div>'
                '<span class="so-card-tag">NIST NVD</span></div>',
                unsafe_allow_html=True,
            )
            dl, dr = st.columns([1.1, 1.0])
            sev_labels = ["Critical", "High", "Medium", "Low", "Unscored"]
            sev_vals = [crit_cves, high_cves, med_cves, low_cves, unspec_cves]
            sev_cols = ["#ef4444", "#f97316", "#eab308", "#38bdf8", "#475569"]
            with dl:
                st.plotly_chart(
                    _donut_figure(sev_labels, sev_vals, sev_cols, _compact(total_cves), "Total", height=195),
                    width="stretch",
                )
            with dr:
                legend_html = ['<div class="so-legend">']
                for lbl, val, clr in zip(sev_labels, sev_vals, sev_cols):
                    pct = (val / total_cves * 100) if total_cves else 0.0
                    legend_html.append(
                        f'<div class="so-leg-row">'
                        f'<span class="so-leg-left"><span class="so-dot" style="background:{clr};"></span>{lbl}</span>'
                        f'<span class="so-leg-val">{val:,} ({pct:.0f}%)</span>'
                        f'</div>'
                    )
                legend_html.append("</div>")
                st.markdown("".join(legend_html), unsafe_allow_html=True)

        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">KEV Additions Over Time</div>'
                '<span class="so-card-tag">Monthly</span></div>',
                unsafe_allow_html=True,
            )
            kt = data["kev_trend"]
            if not kt.empty:
                fig_t = go.Figure()
                fig_t.add_trace(
                    go.Scatter(
                        x=kt["month"],
                        y=kt["ransomware_unknown"],
                        mode="lines",
                        name="Other KEV",
                        line=dict(color="#3b82f6", width=1.8),
                        fill="tozeroy",
                        fillcolor="rgba(59, 130, 246, 0.14)",
                    )
                )
                fig_t.add_trace(
                    go.Scatter(
                        x=kt["month"],
                        y=kt["ransomware_known"],
                        mode="lines",
                        name="Ransomware Known",
                        line=dict(color="#ef4444", width=1.8),
                        fill="tozeroy",
                        fillcolor="rgba(239, 68, 68, 0.18)",
                    )
                )
                fig_t.update_layout(
                    template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    height=225,
                    margin=dict(t=10, b=28, l=30, r=10),
                    legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, font=dict(size=10)),
                    xaxis=dict(showgrid=False, nticks=6, tickfont=dict(size=10, color="#64748b")),
                    yaxis=dict(gridcolor="rgba(148,163,184,0.10)", tickfont=dict(size=10, color="#64748b")),
                )
                st.plotly_chart(fig_t, width="stretch")
            else:
                st.info("No KEV date data available.")

    # CENTER COLUMN: Real Vendor Concentration (no fake geo map) + Active KEV Table
    with col_c:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Exploited Vendor Concentration (CISA KEV)</div>'
                '<span class="so-card-tag">No Geo Fabrication</span></div>',
                unsafe_allow_html=True,
            )
            vd = data["vendors"]
            if not vd.empty:
                vd_plot = vd.iloc[::-1]
                fig_v = go.Figure()
                fig_v.add_trace(
                    go.Bar(
                        y=vd_plot["vendor"],
                        x=vd_plot["other_kev"],
                        name="Other KEV",
                        orientation="h",
                        marker=dict(color="#2563eb"),
                        hovertemplate="<b>%{y}</b><br>Other KEV: %{x}<extra></extra>",
                    )
                )
                fig_v.add_trace(
                    go.Bar(
                        y=vd_plot["vendor"],
                        x=vd_plot["ransomware_known"],
                        name="Ransomware Known",
                        orientation="h",
                        marker=dict(color="#ef4444"),
                        hovertemplate="<b>%{y}</b><br>Ransomware Known: %{x}<extra></extra>",
                    )
                )
                fig_v.update_layout(
                    barmode="stack",
                    template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    height=262,
                    margin=dict(t=8, b=24, l=10, r=14),
                    legend=dict(orientation="h", yanchor="bottom", y=1.01, x=0, font=dict(size=10)),
                    xaxis=dict(gridcolor="rgba(148,163,184,0.10)", tickfont=dict(size=10, color="#64748b")),
                    yaxis=dict(tickfont=dict(size=11, color="#cbd5e1")),
                )
                st.plotly_chart(fig_v, width="stretch")
                st.caption("Real CISA KEV vendor counts. Geographic attack arcs are intentionally omitted because CVE data contains no location coordinates.")
            else:
                st.info("No KEV vendor data available.")

        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Recent Exploited Threats (CISA KEV)</div>'
                '<span class="so-card-tag">Live Feed</span></div>',
                unsafe_allow_html=True,
            )
            rk = data["recent_kev"]
            if not rk.empty:
                rows_html = []
                for _, row in rk.iterrows():
                    rw_pill = (
                        '<span class="so-pill pill-crit">Known</span>'
                        if row["ransomware"] == "Known"
                        else '<span class="so-pill pill-info">Unknown</span>'
                    )
                    rows_html.append(
                        f"<tr>"
                        f"<td class='so-mono'>{html.escape(str(row['cve_id']))}</td>"
                        f"<td>{html.escape(str(row['vendor_project'] or '—'))}</td>"
                        f"<td>{html.escape(str(row['product'] or '—'))}</td>"
                        f"<td>{rw_pill}</td>"
                        f"<td>{html.escape(str(row['date_added'] or '—'))}</td>"
                        f"<td>{html.escape(str(row['due_date'] or '—'))}</td>"
                        f"</tr>"
                    )
                st.markdown(
                    "<table class='so-table'><thead><tr>"
                    "<th>CVE ID</th><th>Vendor</th><th>Product</th><th>Ransomware</th><th>Added</th><th>Due Date</th>"
                    "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table>",
                    unsafe_allow_html=True,
                )
            else:
                st.info("No KEV records found.")

    # RIGHT COLUMN: Critical/High Feed + Data-Driven Insights + High-EPSS Feed
    with col_r:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Priority Critical &amp; High CVEs</div>'
                '<span class="so-card-tag">Top EPSS</span></div>',
                unsafe_allow_html=True,
            )
            cf = data["crit_high_feed"]
            items_html = []
            for _, row in cf.head(4).iterrows():
                clr = _sev_color(row["severity"])
                epss_txt = f"{float(row['epss_score']) * 100:.1f}%" if row["epss_score"] is not None else "N/A"
                cvss_txt = f"{float(row['cvss_score']):.1f}" if row["cvss_score"] is not None else "N/A"
                items_html.append(
                    f"""
                    <div class="so-feed-item">
                      <div class="so-feed-top">
                        <div class="so-feed-title">
                          <span class="so-dot" style="background:{clr};"></span>
                          {html.escape(str(row['cve_id']))}
                        </div>
                        {_sev_pill(row['severity'])}
                      </div>
                      <div class="so-feed-meta">CVSS {cvss_txt} &middot; EPSS {epss_txt} &middot; {html.escape(str(row['summary'] or ''))}...</div>
                    </div>
                    """
                )
            st.markdown("".join(items_html), unsafe_allow_html=True)

        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Computed Data Insights</div>'
                '<span class="so-card-tag">SQL Derived</span></div>',
                unsafe_allow_html=True,
            )
            kev_gap = int(data["kev_not_in_nvd"])
            missing_cvss = int(snap["missing_cvss"])
            missing_epss = int(data["missing_epss"])
            st.markdown(
                f"""
                <div class="so-insight crit">
                  <div class="so-insight-t"><span>KEV enrichment gap</span><span class="so-pill pill-crit">{kev_gap:,} CVEs</span></div>
                  <div class="so-insight-b">{kev_gap:,} of {kev_total:,} CISA KEV records are not yet enriched in NVD vulnerabilities. Run incremental NVD + KEV sync.</div>
                </div>
                <div class="so-insight warn">
                  <div class="so-insight-t"><span>High EPSS exposure (&ge; 50%)</span><span class="so-pill pill-high">{epss_high:,} CVEs</span></div>
                  <div class="so-insight-b">{epss_high:,} tracked CVEs have &ge;50% 30-day population exploitation probability estimates.</div>
                </div>
                <div class="so-insight">
                  <div class="so-insight-t"><span>Missing score transparency</span><span class="so-pill pill-med">{missing_cvss:,} / {missing_epss:,}</span></div>
                  <div class="so-insight-b">{missing_cvss:,} CVEs lack CVSS and {missing_epss:,} lack EPSS. Missing scores are kept NULL (never zeroed).</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # ---- Row 3: Top Vulnerabilities | Asset Match Status | Organization Assets | High-EPSS Feed ----
    b1, b2, b3, b4 = st.columns([1.25, 0.92, 1.15, 1.0], gap="medium")

    with b1:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Top Vulnerabilities</div>'
                '<span class="so-card-tag">CVSS &amp; EPSS</span></div>',
                unsafe_allow_html=True,
            )
            tv = data["top_vulns"]
            rows_html = []
            for _, row in tv.iterrows():
                epss_txt = f"{float(row['epss_score']) * 100:.1f}%" if row["epss_score"] is not None else "—"
                kev_pill = '<span class="so-pill pill-crit">KEV</span>' if row["is_kev"] else '<span class="so-pill pill-info">No</span>'
                rows_html.append(
                    f"<tr>"
                    f"<td class='so-mono'>{html.escape(str(row['cve_id']))}</td>"
                    f"<td>{float(row['cvss_score']):.1f}</td>"
                    f"<td>{epss_txt}</td>"
                    f"<td>{_sev_pill(row['severity'])}</td>"
                    f"<td>{kev_pill}</td>"
                    f"</tr>"
                )
            st.markdown(
                "<table class='so-table'><thead><tr>"
                "<th>CVE ID</th><th>CVSS</th><th>EPSS</th><th>Severity</th><th>KEV</th>"
                "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table>",
                unsafe_allow_html=True,
            )

    with b2:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Asset Match Status</div></div>',
                unsafe_allow_html=True,
            )
            m_labels = ["Confirmed", "Possible", "Unmatched Assets"]
            m_vals = [confirmed_m, possible_m, unmatched_assets]
            m_cols = ["#ef4444", "#eab308", "#3b82f6"]
            st.plotly_chart(
                _donut_figure(m_labels, m_vals, m_cols, str(confirmed_m + possible_m), "Matches", height=168),
                width="stretch",
            )
            st.markdown(
                f"""
                <div class="so-legend" style="padding-top:2px;">
                  <div class="so-leg-row"><span class="so-leg-left"><span class="so-dot" style="background:#ef4444;"></span>Confirmed</span><span class="so-leg-val">{confirmed_m}</span></div>
                  <div class="so-leg-row"><span class="so-leg-left"><span class="so-dot" style="background:#eab308;"></span>Possible (Review)</span><span class="so-leg-val">{possible_m}</span></div>
                  <div class="so-leg-row"><span class="so-leg-left"><span class="so-dot" style="background:#3b82f6;"></span>Unmatched Assets</span><span class="so-leg-val">{unmatched_assets}</span></div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with b3:
        with st.container(border=True):
            st.markdown(
                f'<div class="so-card-hdr"><div class="so-card-title">Assets Tracked</div>'
                f'<span class="so-card-tag">{"Demo Inventory" if snap.get("demo_org_active") else "Live"}</span></div>',
                unsafe_allow_html=True,
            )
            adf = data["assets"]
            rows_html = []
            for _, row in adf.iterrows():
                crit_p = _sev_pill(row["criticality"])
                rows_html.append(
                    f"<tr>"
                    f"<td>{html.escape(str(row['asset_name']))}</td>"
                    f"<td>{html.escape(str(row['version'] or '—'))}</td>"
                    f"<td>{crit_p}</td>"
                    f"<td>{int(row['match_count'])}</td>"
                    f"</tr>"
                )
            st.markdown(
                "<table class='so-table'><thead><tr>"
                "<th>Asset</th><th>Ver</th><th>Crit</th><th>Hits</th>"
                "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table>",
                unsafe_allow_html=True,
            )

    with b4:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">High-EPSS Feed</div>'
                '<span class="so-card-tag">30-Day Est.</span></div>',
                unsafe_allow_html=True,
            )
            ef = data["epss_feed"]
            ef_html = []
            for _, row in ef.head(4).iterrows():
                pct_val = f"{float(row['epss_score']) * 100:.2f}%"
                pctl = f"{float(row['percentile']) * 100:.1f}th" if row["percentile"] is not None else "—"
                ef_html.append(
                    f"""
                    <div class="so-feed-item" style="padding:7px 9px;margin-bottom:6px;">
                      <div class="so-feed-top">
                        <span class="so-mono" style="font-size:0.76rem;font-weight:600;">{html.escape(str(row['cve_id']))}</span>
                        <span class="so-pill pill-high">{pct_val}</span>
                      </div>
                      <div class="so-feed-meta">Percentile: {pctl} &middot; {html.escape(str(row['epss_score_date'] or ''))}</div>
                    </div>
                    """
                )
            st.markdown("".join(ef_html), unsafe_allow_html=True)

    # ---- Row 4: Recent Activity Table + CYBERPULSE Intelligence Pipeline ----
    r4_l, r4_r = st.columns([1.28, 1.0], gap="medium")

    with r4_l:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">Recent NVD &amp; KEV Database Activity</div>'
                '<span class="so-card-tag">Latest Modified</span></div>',
                unsafe_allow_html=True,
            )
            act = data["activity"]
            if not act.empty:
                rows_html = []
                for _, row in act.iterrows():
                    mod_str = str(row["last_modified"])[:16] if row["last_modified"] is not None else "—"
                    cvss_str = f"{float(row['cvss_score']):.1f}" if row["cvss_score"] is not None else "—"
                    rows_html.append(
                        f"<tr>"
                        f"<td>{html.escape(mod_str)}</td>"
                        f"<td class='so-mono'>{html.escape(str(row['cve_id']))}</td>"
                        f"<td>{html.escape(str(row['source']))}</td>"
                        f"<td>{html.escape(str(row['target_product']))}</td>"
                        f"<td>{cvss_str}</td>"
                        f"<td>{_sev_pill(row['severity'])}</td>"
                        f"</tr>"
                    )
                st.markdown(
                    "<table class='so-table'><thead><tr>"
                    "<th>Modified (UTC)</th><th>CVE ID</th><th>Source</th><th>Product</th><th>CVSS</th><th>Severity</th>"
                    "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table>",
                    unsafe_allow_html=True,
                )

    with r4_r:
        with st.container(border=True):
            st.markdown(
                '<div class="so-card-hdr"><div class="so-card-title">CYBERPULSE Intelligence Pipeline</div>'
                '<span class="so-card-tag">Live Counts</span></div>',
                unsafe_allow_html=True,
            )
            st.markdown(
                f"""
                <div class="so-pipe">
                  <div class="so-stage">
                    <div class="so-stage-ring" style="border:2px solid #3b82f6;box-shadow:0 0 14px rgba(59,130,246,0.35);">{_compact(total_cves)}</div>
                    <div class="so-stage-lbl">NVD CVEs</div>
                    <div class="so-stage-sub">Extract</div>
                  </div>
                  <div class="so-arrow">&rarr;</div>
                  <div class="so-stage">
                    <div class="so-stage-ring" style="border:2px solid #a78bfa;box-shadow:0 0 14px rgba(167,139,250,0.3);">{_compact(kev_total)}</div>
                    <div class="so-stage-lbl">CISA KEV</div>
                    <div class="so-stage-sub">Enrich</div>
                  </div>
                  <div class="so-arrow">&rarr;</div>
                  <div class="so-stage">
                    <div class="so-stage-ring" style="border:2px solid #38bdf8;box-shadow:0 0 14px rgba(56,189,248,0.3);">{_compact(snap['epss_scored'])}</div>
                    <div class="so-stage-lbl">EPSS</div>
                    <div class="so-stage-sub">Score</div>
                  </div>
                  <div class="so-arrow">&rarr;</div>
                  <div class="so-stage">
                    <div class="so-stage-ring" style="border:2px solid #eab308;box-shadow:0 0 14px rgba(234,179,8,0.28);">{_compact(snap['cpe_count'])}</div>
                    <div class="so-stage-lbl">CPE Rules</div>
                    <div class="so-stage-sub">Index</div>
                  </div>
                  <div class="so-arrow">&rarr;</div>
                  <div class="so-stage">
                    <div class="so-stage-ring" style="border:2px solid #f97316;box-shadow:0 0 14px rgba(249,115,22,0.3);">{possible_m + confirmed_m}</div>
                    <div class="so-stage-lbl">Matches</div>
                    <div class="so-stage-sub">Verify</div>
                  </div>
                  <div class="so-arrow">&rarr;</div>
                  <div class="so-stage">
                    <div class="so-stage-ring" style="border:2px solid #ef4444;box-shadow:0 0 14px rgba(239,68,68,0.3);">{int(data['risk_scored'])}</div>
                    <div class="so-stage-lbl">Risk Scores</div>
                    <div class="so-stage-sub">Prioritize</div>
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.caption("Stages reflect live MySQL counts. Risk scoring runs once matches are confirmed with complete CVSS & EPSS data.")
