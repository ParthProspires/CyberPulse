"""
CYBERPULSE — Exposure Command Center & Threat Intelligence Platform.

All displayed numbers are queried live from MySQL (`cyberpulse`).
No hardcoded or fabricated vulnerability metrics are used.
"""

from __future__ import annotations

import plotly.express as px
import streamlit as st

from components.command_center import render_command_center_hero
from components.security_overview import render_security_overview
from components.theme import inject_command_center_theme
from dashboard.queries import (
    get_asset_matches,
    get_command_center_snapshot,
    get_dashboard_metrics,
    get_data_status,
    get_epss_distribution,
    get_kev_ransomware_breakdown,
    get_recent_kev,
    get_security_overview_data,
    get_severity_distribution,
    get_top_epss,
    search_vulnerabilities,
)

st.set_page_config(
    page_title="CYBERPULSE | Exposure Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_command_center_theme()

NAV_ITEMS = [
    "Command Center",
    "Security Overview",
    "Vulnerability Explorer",
    "EPSS Intelligence",
    "KEV Intelligence",
    "Asset Analysis",
    "Data Management",
]


def _render_sidebar() -> tuple[str, bool]:
    """Render the dark left navigation sidebar matching the CYBERPULSE layout."""
    with st.sidebar:
        st.markdown(
            """
            <div class="cp-brand">
              <div class="cp-brand-icon">
                <svg width="19" height="19" viewBox="0 0 24 24" fill="none">
                  <path d="M12 2L4 5.6V11.4C4 16.5 7.4 21.1 12 22.5C16.6 21.1 20 16.5 20 11.4V5.6L12 2Z"
                        fill="rgba(255,255,255,0.95)"/>
                  <path d="M12 6.2L7.5 8.2V11.3C7.5 14.3 9.4 17 12 17.9C14.6 17 16.5 14.3 16.5 11.3V8.2L12 6.2Z"
                        fill="#1d4ed8"/>
                </svg>
              </div>
              <div class="cp-brand-text">CyberPulse</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        selected = st.radio(
            "Navigation",
            NAV_ITEMS,
            index=0,
            label_visibility="collapsed",
        )

        st.markdown("<div style='height: 18px'></div>", unsafe_allow_html=True)
        auto_refresh = st.toggle("Live Auto-Refresh (30s)", value=True)

        st.markdown(
            """
            <div class="cp-sidebar-profile">
              <div class="cp-avatar">CP</div>
              <div class="cp-profile-meta">
                <div class="cp-profile-name">CyberPulse DB</div>
                <div class="cp-profile-sub">
                  <span class="cp-live-dot"></span> MySQL Connected · Live
                </div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    return selected, auto_refresh


def _render_topbar(active_page: str) -> None:
    """Render top breadcrumb bar and manual refresh button."""
    left_col, right_col = st.columns([6, 1.3])
    with left_col:
        st.markdown(
            f"""
            <div class="cp-topbar">
              <div class="cp-breadcrumb">Dashboard &nbsp;&rsaquo;&nbsp; <span>{active_page}</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with right_col:
        if st.button("↻ Refresh Now", width="stretch"):
            st.rerun()


def _render_command_center_body() -> None:
    """Live-updating Command Center content queried directly from MySQL."""
    snapshot = get_command_center_snapshot()
    render_command_center_hero(snapshot)

    st.markdown("<div style='height: 10px'></div>", unsafe_allow_html=True)

    c1, c2 = st.columns([1.05, 1])

    with c1:
        st.subheader("CVSS Severity Distribution")
        severity_df = get_severity_distribution()
        if not severity_df.empty:
            severity_df["severity"] = severity_df["severity"].fillna("UNSPECIFIED")
            fig = px.pie(
                severity_df,
                names="severity",
                values="total",
                hole=0.60,
                color="severity",
                color_discrete_map={
                    "CRITICAL": "#ef4444",
                    "HIGH": "#f97316",
                    "MEDIUM": "#eab308",
                    "LOW": "#38bdf8",
                    "UNSPECIFIED": "#475569",
                },
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080c1f",
                plot_bgcolor="#080c1f",
                margin=dict(t=20, b=20, l=20, r=20),
                height=310,
                legend=dict(orientation="h", yanchor="bottom", y=-0.16, xanchor="center", x=0.5),
            )
            st.plotly_chart(fig, width="stretch")
        else:
            st.info("No severity data available.")

    with c2:
        st.subheader("EPSS Exploitation Probability Buckets")
        epss_dist = get_epss_distribution()
        if not epss_dist.empty:
            fig_epss = px.bar(
                epss_dist,
                x="epss_bucket",
                y="total",
                color="epss_bucket",
                color_discrete_sequence=["#ef4444", "#f97316", "#eab308", "#3b82f6", "#334155"],
            )
            fig_epss.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080c1f",
                plot_bgcolor="#080c1f",
                margin=dict(t=20, b=20, l=20, r=20),
                height=310,
                showlegend=False,
                xaxis_title="",
                yaxis_title="CVEs",
            )
            st.plotly_chart(fig_epss, width="stretch")
        else:
            st.info("No EPSS distribution data available.")

    st.caption(
        "EPSS reflects 30-day population-level exploitation probability estimates, not organization-specific attack predictions. "
        "Unmatched assets are not automatically safe."
    )


@st.fragment(run_every="30s")
def _live_command_center_fragment() -> None:
    _render_command_center_body()


@st.fragment(run_every="30s")
def _live_security_overview_fragment() -> None:
    render_security_overview(get_security_overview_data())


def _render_vulnerability_explorer() -> None:
    st.title("Vulnerability Explorer")
    st.caption("Search and filter real CVEs synced from NIST NVD, CISA KEV, and FIRST EPSS.")

    f1, f2, f3, f4 = st.columns([2.2, 1.5, 1, 1])
    with f1:
        term = st.text_input("Search CVE ID, vendor, product, or description", placeholder="e.g. CVE-2026, apache, cisco")
    with f2:
        severities = st.multiselect(
            "Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSPECIFIED"],
            default=[],
        )
    with f3:
        min_cvss = st.number_input("Min CVSS", min_value=0.0, max_value=10.0, value=0.0, step=0.5)
    with f4:
        min_epss = st.number_input("Min EPSS", min_value=0.0, max_value=1.0, value=0.0, step=0.05)

    kev_only = st.checkbox("CISA KEV Listed Only", value=False)
    df = search_vulnerabilities(
        search_term=term,
        severities=severities or None,
        kev_only=kev_only,
        min_cvss=min_cvss,
        min_epss=min_epss,
        limit=100,
    )

    st.caption(f"Showing {len(df)} matching records (max 100 per query).")
    if not df.empty:
        st.dataframe(df, width="stretch", hide_index=True)
    else:
        st.info("No vulnerabilities match the selected filters.")


def _render_epss_view() -> None:
    st.title("EPSS Intelligence")
    st.caption("FIRST Exploit Prediction Scoring System — latest daily snapshot.")

    c1, c2 = st.columns([1, 1])
    with c1:
        st.subheader("Top 10 EPSS Scores")
        epss_df = get_top_epss()
        if not epss_df.empty:
            st.dataframe(epss_df, width="stretch", hide_index=True)
        else:
            st.info("No EPSS data available.")

    with c2:
        st.subheader("Score Distribution")
        dist_df = get_epss_distribution()
        if not dist_df.empty:
            fig = px.bar(
                dist_df,
                x="total",
                y="epss_bucket",
                orientation="h",
                color="total",
                color_continuous_scale="Blues",
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080c1f",
                plot_bgcolor="#080c1f",
                height=380,
                yaxis_title="",
                xaxis_title="CVEs",
            )
            st.plotly_chart(fig, width="stretch")
        else:
            st.info("No EPSS distribution available.")


def _render_kev_view() -> None:
    st.title("KEV Intelligence")
    st.caption("CISA Known Exploited Vulnerabilities Catalog.")

    c1, c2 = st.columns([1.4, 1])
    with c1:
        st.subheader("Recently Added KEV Records")
        kev_df = get_recent_kev()
        if not kev_df.empty:
            st.dataframe(kev_df, width="stretch", hide_index=True)
        else:
            st.info("No KEV records available.")

    with c2:
        st.subheader("Known Ransomware Campaign Use")
        r_df = get_kev_ransomware_breakdown()
        if not r_df.empty:
            fig = px.pie(
                r_df,
                names="ransomware_use",
                values="total",
                hole=0.58,
                color_discrete_sequence=["#2563eb", "#ef4444", "#475569"],
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080c1f",
                plot_bgcolor="#080c1f",
                height=340,
            )
            st.plotly_chart(fig, width="stretch")
        else:
            st.info("No ransomware data available.")


def _render_asset_view() -> None:
    st.title("Organization Asset Analysis")
    st.caption("Demo inventory — replace with real organization data before operational use.")

    metrics = get_dashboard_metrics()
    k1, k2, k3 = st.columns(3)
    k1.metric("Organization Assets", metrics["organization_assets"])
    k2.metric("Candidate Matches", metrics["candidate_matches"])
    k3.metric("Needs Manual Review", metrics["needs_review"])

    match_df = get_asset_matches()
    if not match_df.empty:
        st.dataframe(match_df, width="stretch", hide_index=True)
    else:
        st.info("No asset matching records available.")

    st.warning(
        "Current matches require manual review. They are not confirmed vulnerability findings."
    )


def _render_data_management() -> None:
    st.title("Data Management & Freshness")
    st.caption("Official source configuration and synchronization audit history.")

    snapshot = get_command_center_snapshot()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total CVEs", f"{snapshot['total_cves']:,}")
    m2.metric("Missing CVSS", f"{snapshot['missing_cvss']:,}")
    m3.metric("Latest EPSS Date", snapshot["latest_epss_date"])
    m4.metric("Latest KEV Added", snapshot["latest_kev_date"])

    sources_df, logs_df = get_data_status()
    st.subheader("Configured Data Sources")
    st.dataframe(sources_df, width="stretch", hide_index=True)

    st.subheader("Recent Sync Logs")
    if not logs_df.empty:
        st.dataframe(logs_df, width="stretch", hide_index=True)
    else:
        st.info("No synchronization runs recorded in sync_logs yet. Phase 2 ETL will populate this automatically.")


def main() -> None:
    selected_page, auto_refresh = _render_sidebar()
    _render_topbar(selected_page)

    try:
        if selected_page == "Command Center":
            if auto_refresh:
                _live_command_center_fragment()
            else:
                _render_command_center_body()
        elif selected_page == "Security Overview":
            if auto_refresh:
                _live_security_overview_fragment()
            else:
                render_security_overview(get_security_overview_data())
        elif selected_page == "Vulnerability Explorer":
            _render_vulnerability_explorer()
        elif selected_page == "EPSS Intelligence":
            _render_epss_view()
        elif selected_page == "KEV Intelligence":
            _render_kev_view()
        elif selected_page == "Asset Analysis":
            _render_asset_view()
        elif selected_page == "Data Management":
            _render_data_management()
    except Exception as exc:
        st.error(f"Dashboard loading failed: {exc}")
        st.info("Check your MySQL connection and database tables.")


main()
