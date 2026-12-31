"""
Risk Scenarios & What-If Simulator page powered 100% by real MySQL intelligence.

Mirrors the sleek dark obsidian/purple-navy Risk Scenarios layout:
  - Top left: stacked Highest Risk & Lowest Likelihood cards (real EPSS/CVSS rankings)
  - Top right: glowing Likelihood (EPSS %) vs. Impact (CVSS) quadrant scatter chart
    plus an interactive What-If Simulator tab (never mutates external CVSS/EPSS!)
  - Bottom: filterable Risk Scenarios table with live category counts and horizontal
    gradient EPSS likelihood bars (no fake dollar loss values or fake attack actors)
"""

from __future__ import annotations

import html

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from components.theme import render_html

from dashboard.queries import get_risk_scenarios_data

CRITICALITY_MAP = {"Critical": 100.0, "High": 80.0, "Medium": 50.0, "Low": 20.0}
CONFIDENCE_MAP = {"Confirmed (100)": 100.0, "Possible / Review (50)": 50.0}
CATEGORIES = [
    "All",
    "KEV Listed",
    "Ransomware KEV",
    "EPSS >= 50%",
    "Asset Matches",
]


def _inject_scenario_styles() -> None:
    render_html(
        """
        <style>
        .rs-rank-card {
            background: linear-gradient(180deg, #0d0f20 0%, #090a17 100%);
            border: 1px solid #222645;
            border-radius: 14px;
            padding: 16px 18px;
            margin-bottom: 14px;
        }
        .rs-rank-hdr {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 10px;
        }
        .rs-rank-title {
            font-size: 0.96rem;
            font-weight: 600;
            color: #f1f5f9;
        }
        .rs-chip {
            font-size: 0.70rem;
            color: #cbd5e1;
            background: rgba(148, 163, 184, 0.12);
            border: 1px solid #2a3052;
            padding: 3px 9px;
            border-radius: 999px;
            white-space: nowrap;
        }
        .rs-sub-hdr {
            display: flex;
            justify-content: space-between;
            font-size: 0.66rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #64748b;
            padding-bottom: 7px;
            border-bottom: 1px solid rgba(51, 65, 85, 0.55);
        }
        .rs-rank-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            padding: 10px 0;
            border-bottom: 1px solid rgba(30, 41, 59, 0.55);
        }
        .rs-rank-row:last-child { border-bottom: none; padding-bottom: 2px; }
        .rs-rank-name {
            font-size: 0.79rem;
            color: #e2e8f0;
            font-weight: 500;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        .rs-rank-meta {
            font-size: 0.69rem;
            color: #64748b;
            margin-top: 2px;
        }
        .rs-up { font-size: 0.78rem; font-weight: 600; color: #f87171; white-space: nowrap; }
        .rs-dn { font-size: 0.78rem; font-weight: 600; color: #34d399; white-space: nowrap; }
        .rs-legend-row {
            display: flex;
            justify-content: center;
            gap: 10px;
            margin-top: 6px;
        }
        .rs-leg-pill {
            font-size: 0.72rem;
            font-weight: 500;
            padding: 3px 11px;
            border-radius: 6px;
        }
        .rs-leg-high { background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.35); }
        .rs-leg-med  { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
        .rs-leg-low  { background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.35); }
        .rs-table-wrap {
            background: #090b19;
            border: 1px solid #222645;
            border-radius: 14px;
            overflow-x: auto;
            margin-top: 8px;
        }
        .rs-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.80rem;
        }
        .rs-table th {
            text-align: left;
            font-size: 0.68rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-weight: 500;
            color: #64748b;
            padding: 11px 14px;
            border-bottom: 1px solid #1e2240;
            white-space: nowrap;
        }
        .rs-table td {
            padding: 10px 14px;
            border-bottom: 1px solid rgba(30, 34, 64, 0.72);
            color: #cbd5e1;
            vertical-align: middle;
        }
        .rs-table tr:last-child td { border-bottom: none; }
        .rs-table tr:hover td { background: rgba(99, 102, 241, 0.06); }
        .rs-bar-wrap {
            display: flex;
            align-items: center;
            gap: 10px;
            min-width: 170px;
        }
        .rs-bar-bg {
            flex: 1;
            height: 6px;
            border-radius: 999px;
            background: rgba(148, 163, 184, 0.18);
            overflow: hidden;
        }
        .rs-bar-fill {
            height: 100%;
            border-radius: 999px;
            background: linear-gradient(90deg, #f97316 0%, #ef4444 65%, #3b82f6 100%);
        }
        .rs-pct {
            font-size: 0.75rem;
            color: #e2e8f0;
            font-variant-numeric: tabular-nums;
            min-width: 44px;
            text-align: right;
        }
        .rs-lvl {
            display: inline-block;
            font-size: 0.67rem;
            font-weight: 600;
            padding: 2px 8px;
            border-radius: 999px;
            white-space: nowrap;
        }
        .lvl-crit { background: rgba(239, 68, 68, 0.18); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.38); }
        .lvl-high { background: rgba(249, 115, 22, 0.18); color: #fb923c; border: 1px solid rgba(249, 115, 22, 0.38); }
        .lvl-med  { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
        .lvl-low  { background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.35); }
        .rs-mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #c4b5fd; font-weight: 600; }
        </style>
        """
    )


def _compute_priority_scores(
    df: pd.DataFrame,
    asset_crit_score: float,
    confidence_score: float,
    w_cvss: float = 0.25,
    w_epss: float = 0.20,
    w_kev: float = 0.25,
    w_crit: float = 0.20,
    w_conf: float = 0.10,
) -> pd.DataFrame:
    """Compute CYBERPULSE priority scores (0-100) without mutating source CVSS/EPSS."""
    out = df.copy()
    if out.empty:
        return out

    c_comp = out["cvss_score"].astype(float) * 10.0
    e_comp = out["epss_score"].astype(float) * 100.0
    k_comp = np.where(out["is_kev"].astype(int) == 1, 100.0, 0.0)

    if "criticality" in out.columns:
        a_comp = out["criticality"].map(CRITICALITY_MAP).fillna(asset_crit_score).astype(float)
    else:
        a_comp = float(asset_crit_score)

    if "match_confidence" in out.columns:
        x_comp = out["match_confidence"].astype(float)
    else:
        x_comp = float(confidence_score)

    scores = (
        c_comp * w_cvss
        + e_comp * w_epss
        + k_comp * w_kev
        + a_comp * w_crit
        + x_comp * w_conf
    )
    out["priority_score"] = np.round(scores, 2)
    out["risk_level"] = np.select(
        [out["priority_score"] >= 80, out["priority_score"] >= 60, out["priority_score"] >= 35],
        ["CRITICAL", "HIGH", "MEDIUM"],
        default="LOW",
    )
    return out


def _level_badge(level: str) -> str:
    lv = level.upper()
    if lv == "CRITICAL":
        return '<span class="rs-lvl lvl-crit">CRITICAL</span>'
    if lv == "HIGH":
        return '<span class="rs-lvl lvl-high">HIGH</span>'
    if lv == "MEDIUM":
        return '<span class="rs-lvl lvl-med">MEDIUM</span>'
    return '<span class="rs-lvl lvl-low">LOW</span>'


def _parse_float(raw: str | None, default: float, lo: float, hi: float) -> float:
    try:
        val = float(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, val))


def render_risk_scenarios() -> None:
    """Render the live Risk Scenarios & What-If Simulator page."""
    _inject_scenario_styles()

    data = get_risk_scenarios_data()
    all_df = data["all"]
    asset_matches_df = data["asset_matches"]
    counts = data["counts"]
    epss_dates = data["epss_dates"]
    latest_date = epss_dates[0] if epss_dates else "No snapshot"

    # Restore refresh-safe URL filters
    if "rs_cat" not in st.session_state:
        qp_cat = st.query_params.get("rs_cat", "All")
        st.session_state["rs_cat"] = qp_cat if qp_cat in CATEGORIES else "All"
    if "rs_q" not in st.session_state:
        st.session_state["rs_q"] = st.query_params.get("rs_q", "")
    if "rs_cvss_t" not in st.session_state:
        st.session_state["rs_cvss_t"] = _parse_float(st.query_params.get("rs_cvss_t"), 7.0, 0.0, 10.0)
    if "rs_epss_t" not in st.session_state:
        st.session_state["rs_epss_t"] = _parse_float(st.query_params.get("rs_epss_t"), 0.50, 0.0, 1.0)
    if "rs_crit" not in st.session_state:
        qp_crit = st.query_params.get("rs_crit", "High")
        st.session_state["rs_crit"] = qp_crit if qp_crit in CRITICALITY_MAP else "High"
    if "rs_conf" not in st.session_state:
        qp_conf = st.query_params.get("rs_conf", "Possible / Review (50)")
        st.session_state["rs_conf"] = qp_conf if qp_conf in CONFIDENCE_MAP else "Possible / Review (50)"

    render_html(
        f"""
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          <div>
            <h1 style="margin:0;padding:0;font-size:1.75rem;">Risk Scenarios</h1>
            <div style="color:#8b98b8;font-size:0.84rem;margin-top:2px;">
              Real likelihood (EPSS) vs. technical severity (CVSS) scenarios &mdash; zero simulated loss amounts or dummy actors.
            </div>
          </div>
          <span class="rs-chip">EPSS Snapshot: {html.escape(latest_date)}</span>
        </div>
        """
    )

    if all_df.empty:
        st.info("No CVEs with both CVSS and EPSS scores are currently available in MySQL.")
        return

    crit_score = CRITICALITY_MAP[st.session_state["rs_crit"]]
    conf_score = CONFIDENCE_MAP[st.session_state["rs_conf"]]

    # Compute priority scores across live dataset using current What-If context
    scored_all = _compute_priority_scores(all_df, crit_score, conf_score)

    # ---- Top Row: Left Stacked Ranking Cards | Right Glowing Scatter Matrix ----
    top_l, top_r = st.columns([1.0, 1.85], gap="medium")

    with top_l:
        # Worst / Highest Exploitation Risk (real top 3 by priority then EPSS)
        worst = scored_all.sort_values(
            ["priority_score", "epss_score", "cvss_score"], ascending=[False, False, False]
        ).head(3)
        worst_rows = []
        for _, r in worst.iterrows():
            src = r["vendor_project"] or ("CISA KEV" if int(r["is_kev"]) == 1 else "NVD")
            epss_pct = float(r["epss_score"]) * 100.0
            worst_rows.append(
                f"""
                <div class="rs-rank-row">
                  <div style="min-width:0;">
                    <div class="rs-rank-name">{html.escape(str(r['cve_id']))} &middot; {html.escape(str(src))}</div>
                    <div class="rs-rank-meta">CVSS {float(r['cvss_score']):.1f} &middot; Score {float(r['priority_score']):.1f}/100</div>
                  </div>
                  <div class="rs-up">&#9650; {epss_pct:.1f}%</div>
                </div>
                """
            )
        render_html(
            f"""
            <div class="rs-rank-card">
              <div class="rs-rank-hdr">
                <div class="rs-rank-title">Highest Risk Scenarios</div>
                <span class="rs-chip">{html.escape(latest_date)}</span>
              </div>
              <div class="rs-sub-hdr"><span>CVE &amp; Source</span><span>EPSS Likelihood</span></div>
              {''.join(worst_rows)}
            </div>
            """
        )

        # Best / Lowest Exploitation Risk (real bottom 3 EPSS)
        best = scored_all.sort_values(
            ["epss_score", "cvss_score"], ascending=[True, True]
        ).head(3)
        best_rows = []
        for _, r in best.iterrows():
            epss_pct = float(r["epss_score"]) * 100.0
            best_rows.append(
                f"""
                <div class="rs-rank-row">
                  <div style="min-width:0;">
                    <div class="rs-rank-name">{html.escape(str(r['cve_id']))} &middot; {html.escape(str(r['severity']))}</div>
                    <div class="rs-rank-meta">CVSS {float(r['cvss_score']):.1f} &middot; Score {float(r['priority_score']):.1f}/100</div>
                  </div>
                  <div class="rs-dn">&#9660; {epss_pct:.3f}%</div>
                </div>
                """
            )
        render_html(
            f"""
            <div class="rs-rank-card">
              <div class="rs-rank-hdr">
                <div class="rs-rank-title">Lowest Likelihood Scenarios</div>
                <span class="rs-chip">{len(epss_dates)} Snapshot(s)</span>
              </div>
              <div class="rs-sub-hdr"><span>CVE &amp; Severity</span><span>EPSS Likelihood</span></div>
              {''.join(best_rows)}
            </div>
            """
        )

    with top_r:
        with st.container(border=True):
            render_html(
                "<div style='font-size:1.05rem;font-weight:600;color:#f1f5f9;margin-bottom:4px;'>"
                "Top Risk Scenarios</div>"
            )
            tab_thresh, tab_sim = st.tabs(["Risk Threshold", "What-If Simulator"])

            with tab_thresh:
                tc1, tc2 = st.columns(2)
                with tc1:
                    cvss_t = st.slider(
                        "CVSS Threshold", min_value=0.0, max_value=10.0, step=0.5, key="rs_cvss_t"
                    )
                with tc2:
                    epss_t = st.slider(
                        "EPSS Threshold", min_value=0.0, max_value=1.0, step=0.05, key="rs_epss_t"
                    )

                # Sample top 150 highest-risk real CVEs for crisp readable bubble spacing
                plot_df = scored_all.sort_values(
                    ["priority_score", "epss_score"], ascending=[False, False]
                ).head(150).copy()
                plot_df["epss_pct"] = plot_df["epss_score"] * 100.0
                plot_df["bucket"] = np.select(
                    [
                        (plot_df["cvss_score"] >= cvss_t) & (plot_df["epss_score"] >= epss_t),
                        (plot_df["cvss_score"] >= cvss_t) | (plot_df["epss_score"] >= epss_t),
                    ],
                    ["High Risk", "Medium Risk"],
                    default="Low Risk",
                )

                fig = go.Figure()
                bucket_styles = [
                    ("High Risk", "#f97316", "rgba(239, 68, 68, 0.85)", 15),
                    ("Medium Risk", "#fbbf24", "rgba(245, 158, 11, 0.82)", 12),
                    ("Low Risk", "#4ade80", "rgba(34, 197, 94, 0.78)", 10),
                ]
                counts_bucket = {}
                for b_name, line_c, fill_c, sz in bucket_styles:
                    sub = plot_df[plot_df["bucket"] == b_name]
                    counts_bucket[b_name] = int(len(sub))
                    if sub.empty:
                        continue
                    fig.add_trace(
                        go.Scatter(
                            x=sub["epss_pct"],
                            y=sub["cvss_score"],
                            mode="markers",
                            name=b_name,
                            marker=dict(
                                size=sz,
                                color=fill_c,
                                line=dict(color=line_c, width=1.6),
                            ),
                            customdata=sub[["cve_id", "priority_score", "severity", "is_kev"]].to_numpy(dtype=object),
                            hovertemplate=(
                                "<b>%{customdata[0]}</b><br>"
                                "EPSS Likelihood: %{x:.2f}%<br>"
                                "CVSS Score: %{y:.1f}<br>"
                                "Priority Score: %{customdata[1]:.1f}/100<br>"
                                "Severity: %{customdata[2]} | KEV: %{customdata[3]}<extra></extra>"
                            ),
                        )
                    )

                # Dashed blue/violet threshold crosshairs matching reference
                fig.add_vline(x=epss_t * 100.0, line_dash="dot", line_color="#6366f1", line_width=1.6)
                fig.add_hline(y=cvss_t, line_dash="dot", line_color="#6366f1", line_width=1.6)
                fig.add_trace(
                    go.Scatter(
                        x=[epss_t * 100.0],
                        y=[cvss_t],
                        mode="markers",
                        marker=dict(size=10, color="#6366f1", line=dict(color="#c4b5fd", width=1.5)),
                        showlegend=False,
                        hovertemplate="Threshold (EPSS %{x:.0f}%, CVSS %{y:.1f})<extra></extra>",
                    )
                )

                fig.update_layout(
                    template="plotly_dark",
                    paper_bgcolor="#090b19",
                    plot_bgcolor="#090b19",
                    height=265,
                    margin=dict(t=10, b=36, l=44, r=18),
                    showlegend=False,
                    xaxis=dict(
                        title="EPSS Likelihood (%)",
                        range=[-2, 102],
                        gridcolor="rgba(148,163,184,0.08)",
                        tickfont=dict(size=10, color="#64748b"),
                    ),
                    yaxis=dict(
                        title="CVSS Impact (0–10)",
                        range=[-0.4, 10.6],
                        gridcolor="rgba(148,163,184,0.08)",
                        tickfont=dict(size=10, color="#64748b"),
                    ),
                )
                st.plotly_chart(fig, width="stretch")

                render_html(
                    f"""
                    <div class="rs-legend-row">
                      <span class="rs-leg-pill rs-leg-high">High Risk ({counts_bucket.get('High Risk', 0)})</span>
                      <span class="rs-leg-pill rs-leg-med">Medium Risk ({counts_bucket.get('Medium Risk', 0)})</span>
                      <span class="rs-leg-pill rs-leg-low">Low Risk ({counts_bucket.get('Low Risk', 0)})</span>
                    </div>
                    <div style="text-align:center;color:#64748b;font-size:0.70rem;margin-top:6px;">
                      Top 150 highest-priority real CVEs plotted.
                    </div>
                    """
                )

            with tab_sim:
                st.caption(
                    "Adjust organizational assumptions to simulate priority scores. "
                    "External NIST NVD CVSS and FIRST EPSS values are NEVER modified."
                )
                sc1, sc2 = st.columns(2)
                with sc1:
                    sel_crit = st.selectbox(
                        "Assumed Asset Criticality (A)", list(CRITICALITY_MAP.keys()), key="rs_crit"
                    )
                with sc2:
                    sel_conf = st.selectbox(
                        "Assumed Match Confidence (X)", list(CONFIDENCE_MAP.keys()), key="rs_conf"
                    )

                # Compare Baseline (Medium/Possible) vs Simulated selection on top 5 CVEs
                base_cmp = _compute_priority_scores(all_df.head(5), 50.0, 50.0)
                sim_cmp = _compute_priority_scores(
                    all_df.head(5), CRITICALITY_MAP[sel_crit], CONFIDENCE_MAP[sel_conf]
                )
                cmp_df = pd.DataFrame(
                    {
                        "CVE ID": sim_cmp["cve_id"],
                        "CVSS": sim_cmp["cvss_score"].round(1),
                        "EPSS %": (sim_cmp["epss_score"] * 100).round(2),
                        "Baseline (Med/50)": base_cmp["priority_score"],
                        "Simulated Score": sim_cmp["priority_score"],
                        "Delta": (sim_cmp["priority_score"] - base_cmp["priority_score"]).round(2),
                        "New Level": sim_cmp["risk_level"],
                    }
                )
                st.dataframe(cmp_df, width="stretch", hide_index=True)

    # Sync URL params for refresh persistence
    for key, val, default in [
        ("rs_cvss_t", f"{st.session_state['rs_cvss_t']:.1f}", "7.0"),
        ("rs_epss_t", f"{st.session_state['rs_epss_t']:.2f}", "0.50"),
        ("rs_crit", st.session_state["rs_crit"], "High"),
        ("rs_conf", st.session_state["rs_conf"], "Possible / Review (50)"),
    ]:
        if val != default:
            if st.query_params.get(key) != val:
                st.query_params[key] = val
        elif key in st.query_params:
            del st.query_params[key]

    # ---- Bottom Full-Width Risk Scenarios Table ----
    with st.container(border=True):
        bh_l, bh_r = st.columns([3.2, 1.4])
        with bh_l:
            cat_labels = {
                "All": f"All ({counts['all']:,})",
                "KEV Listed": f"KEV Listed ({counts['kev']:,})",
                "Ransomware KEV": f"Ransomware ({counts['ransomware']:,})",
                "EPSS >= 50%": f"EPSS >= 50% ({counts['high_epss']:,})",
                "Asset Matches": f"Asset Matches ({counts['asset_matches']:,})",
            }
            selected_cat = st.radio(
                "Scenario Category",
                CATEGORIES,
                format_func=lambda c: cat_labels[c],
                horizontal=True,
                key="rs_cat",
                label_visibility="collapsed",
            )
        with bh_r:
            q = st.text_input(
                "Search scenarios",
                placeholder="Search CVE, vendor, asset...",
                label_visibility="collapsed",
                key="rs_q",
            )

        for key, val, default in [("rs_cat", selected_cat, "All"), ("rs_q", q.strip(), "")]:
            if val != default:
                if st.query_params.get(key) != val:
                    st.query_params[key] = val
            elif key in st.query_params:
                del st.query_params[key]

        # Select matching real dataset
        if selected_cat == "Asset Matches":
            table_df = _compute_priority_scores(asset_matches_df, crit_score, conf_score)
            is_asset_mode = True
        else:
            table_df = scored_all.copy()
            is_asset_mode = False
            if selected_cat == "KEV Listed":
                table_df = table_df[table_df["is_kev"] == 1]
            elif selected_cat == "Ransomware KEV":
                table_df = table_df[table_df["ransomware_use"] == "Known"]
            elif selected_cat == "EPSS >= 50%":
                table_df = table_df[table_df["epss_score"] >= 0.5]

        term = q.strip().lower()
        if term and not table_df.empty:
            if is_asset_mode:
                mask = (
                    table_df["cve_id"].str.lower().str.contains(term, na=False, regex=False)
                    | table_df["asset_name"].str.lower().str.contains(term, na=False, regex=False)
                    | table_df["product"].str.lower().str.contains(term, na=False, regex=False)
                )
            else:
                mask = (
                    table_df["cve_id"].str.lower().str.contains(term, na=False, regex=False)
                    | table_df["summary"].str.lower().str.contains(term, na=False, regex=False)
                    | table_df["vendor_project"].str.lower().str.contains(term, na=False, regex=False)
                    | table_df["product"].str.lower().str.contains(term, na=False, regex=False)
                )
            table_df = table_df[mask]

        table_df = table_df.sort_values(
            ["priority_score", "epss_score", "cvss_score"], ascending=[False, False, False]
        ).head(25)

        if not table_df.empty:
            rows_html = []
            for _, row in table_df.iterrows():
                epss_pct = max(0.0, min(100.0, float(row["epss_score"]) * 100.0))
                if is_asset_mode:
                    surface = f"{row['asset_name']} ({row['product']} {row['version'] or ''})".strip()
                    star = "<span style='color:#f59e0b;'>&#9733;</span>"
                else:
                    surface = (
                        f"{row['vendor_project']} {row['product']}".strip()
                        if row["vendor_project"] or row["product"]
                        else "NVD Feed"
                    )
                    star = (
                        "<span style='color:#f87171;'>&#9733;</span>"
                        if int(row["is_kev"]) == 1
                        else "<span style='color:#475569;'>&#9734;</span>"
                    )
                rows_html.append(
                    "<tr>"
                    f"<td style='width:26px;'>{star}</td>"
                    f"<td><span class='rs-mono'>{html.escape(str(row['cve_id']))}</span>"
                    f"<div style='font-size:0.71rem;color:#64748b;max-width:340px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;'>{html.escape(str(row['summary'] or ''))}</div></td>"
                    f"<td>{html.escape(surface)}</td>"
                    f"<td><div class='rs-bar-wrap'><div class='rs-bar-bg'><div class='rs-bar-fill' style='width:{epss_pct:.1f}%;'></div></div>"
                    f"<span class='rs-pct'>{epss_pct:.1f}%</span></div></td>"
                    f"<td style='font-weight:600;color:#e2e8f0;'>{float(row['cvss_score']):.1f}</td>"
                    f"<td style='font-weight:600;color:#c4b5fd;'>{float(row['priority_score']):.1f}/100</td>"
                    f"<td>{_level_badge(row['risk_level'])}</td>"
                    "</tr>"
                )
            render_html(
                "<div class='rs-table-wrap'><table class='rs-table'><thead><tr>"
                "<th></th><th>Scenario / CVE</th><th>Attack Surface / Source</th>"
                "<th>Likelihood (EPSS)</th><th>CVSS Score</th><th>Priority Score</th><th>Risk Level</th>"
                "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table></div>"
            )
            st.caption("Showing top 25 matching scenarios ordered by CYBERPULSE Priority Score. No financial loss figures are fabricated.")
        else:
            st.info("No risk scenarios match your current filter.")
