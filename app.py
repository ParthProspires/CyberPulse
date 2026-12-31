"""
CYBERPULSE — Exposure Command Center & Threat Intelligence Platform.

All displayed numbers are queried live from MySQL (`cyberpulse`).
No hardcoded or fabricated vulnerability metrics are used.
"""

from __future__ import annotations

import plotly.express as px
import streamlit as st

from components.command_center import render_command_center_hero
from components.risk_forecast import render_risk_posture_forecast
from components.risk_scenarios import render_risk_scenarios
from components.security_overview import render_security_overview
from components.software_inventory import render_software_inventory
from components.theme import inject_command_center_theme, render_html
from dashboard.queries import (
    count_vulnerabilities,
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
    "Software Inventory",
    "Risk & Forecast",
    "Risk Scenarios",
    "Vulnerability Explorer",
    "EPSS Intelligence",
    "KEV Intelligence",
    "Asset Analysis",
    "Data Management",
]


def _parse_float_param(raw: str | None, default: float, min_val: float, max_val: float) -> float:
    try:
        value = float(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, value))


def _render_sidebar() -> tuple[str, bool]:
    """Render the dark left navigation sidebar with refresh-safe URL page persistence."""
    if "active_page" not in st.session_state:
        qp_page = st.query_params.get("page", "")
        st.session_state["active_page"] = qp_page if qp_page in NAV_ITEMS else NAV_ITEMS[0]

    def _sync_page_param() -> None:
        st.query_params["page"] = st.session_state["active_page"]

    with st.sidebar:
        render_html(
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
            """
        )

        selected = st.radio(
            "Navigation",
            NAV_ITEMS,
            key="active_page",
            on_change=_sync_page_param,
            label_visibility="collapsed",
        )

        if st.query_params.get("page") != selected:
            st.query_params["page"] = selected

        st.markdown("<div style='height: 18px'></div>", unsafe_allow_html=True)
        auto_refresh = st.toggle("Live Auto-Refresh (30s)", value=True)

        render_html(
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
            """
        )

    return selected, auto_refresh


def _render_topbar(active_page: str) -> None:
    """Render top breadcrumb bar and manual refresh button."""
    left_col, right_col = st.columns([6, 1.3])
    with left_col:
        render_html(
            f"""
            <div class="cp-topbar">
              <div class="cp-breadcrumb">Dashboard &nbsp;&rsaquo;&nbsp; <span>{active_page}</span></div>
            </div>
            """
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
    st.caption(
        "Search and filter real CVEs synced from NIST NVD, CISA KEV, and FIRST EPSS. "
        "All filters persist in the URL across browser refreshes."
    )

    valid_severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSPECIFIED"]
    valid_sorts = ["Highest CVSS", "Highest EPSS", "Newest Published", "Lowest CVSS"]
    valid_limits = [100, 250, 500]

    # Restore missing widget state from URL query params so F5 refreshes and page switches keep all filters.
    if "ve_term" not in st.session_state:
        st.session_state["ve_term"] = st.query_params.get("q", "")
    if "ve_sev" not in st.session_state:
        raw_sev = st.query_params.get("sev", "")
        st.session_state["ve_sev"] = [s for s in raw_sev.split(",") if s in valid_severities]
    if "ve_cvss" not in st.session_state:
        st.session_state["ve_cvss"] = _parse_float_param(st.query_params.get("cvss"), 0.0, 0.0, 10.0)
    if "ve_epss" not in st.session_state:
        st.session_state["ve_epss"] = _parse_float_param(st.query_params.get("epss"), 0.0, 0.0, 1.0)
    if "ve_kev" not in st.session_state:
        st.session_state["ve_kev"] = st.query_params.get("kev", "0") == "1"
    if "ve_sort" not in st.session_state:
        raw_sort = st.query_params.get("sort", "Highest CVSS")
        st.session_state["ve_sort"] = raw_sort if raw_sort in valid_sorts else "Highest CVSS"
    if "ve_limit" not in st.session_state:
        try:
            raw_limit = int(st.query_params.get("limit", "100"))
        except ValueError:
            raw_limit = 100
        st.session_state["ve_limit"] = raw_limit if raw_limit in valid_limits else 100

    def _clear_filters() -> None:
        st.session_state["ve_term"] = ""
        st.session_state["ve_sev"] = []
        st.session_state["ve_cvss"] = 0.0
        st.session_state["ve_epss"] = 0.0
        st.session_state["ve_kev"] = False
        st.session_state["ve_sort"] = "Highest CVSS"
        st.session_state["ve_limit"] = 100
        for param_key in ("q", "sev", "cvss", "epss", "kev", "sort", "limit"):
            if param_key in st.query_params:
                del st.query_params[param_key]

    with st.container(border=True):
        r1c1, r1c2, r1c3, r1c4 = st.columns([2.2, 1.6, 1.1, 0.8])
        with r1c1:
            term = st.text_input(
                "Search CVE ID, vendor, product, or description",
                placeholder="e.g. CVE-2026, apache, cisco",
                key="ve_term",
            )
        with r1c2:
            severities = st.multiselect(
                "Severity",
                valid_severities,
                key="ve_sev",
            )
        with r1c3:
            sort_by = st.selectbox("Sort By", valid_sorts, key="ve_sort")
        with r1c4:
            limit = st.selectbox("Max Rows", valid_limits, key="ve_limit")

        r2c1, r2c2, r2c3, r2c4 = st.columns([1.6, 1.6, 1.1, 0.7])
        with r2c1:
            min_cvss = st.slider(
                "Min CVSS Score",
                min_value=0.0,
                max_value=10.0,
                step=0.1,
                format="%.1f",
                key="ve_cvss",
            )
        with r2c2:
            min_epss = st.slider(
                "Min EPSS Probability",
                min_value=0.0,
                max_value=1.0,
                step=0.01,
                format="%.2f",
                key="ve_epss",
            )
        with r2c3:
            st.markdown("<div style='height: 22px'></div>", unsafe_allow_html=True)
            kev_only = st.checkbox("CISA KEV Listed Only", key="ve_kev")
        with r2c4:
            st.markdown("<div style='height: 18px'></div>", unsafe_allow_html=True)
            st.button("Reset Filters", on_click=_clear_filters, width="stretch")

    # Persist all current filter values into URL query parameters so refresh keeps them.
    desired_params = {
        "page": "Vulnerability Explorer",
        "q": term.strip(),
        "sev": ",".join(severities),
        "cvss": f"{min_cvss:.1f}" if min_cvss > 0 else "",
        "epss": f"{min_epss:.2f}" if min_epss > 0 else "",
        "kev": "1" if kev_only else "",
        "sort": sort_by if sort_by != "Highest CVSS" else "",
        "limit": str(limit) if limit != 100 else "",
    }
    for k, v in desired_params.items():
        if v:
            if st.query_params.get(k) != v:
                st.query_params[k] = v
        elif k in st.query_params:
            del st.query_params[k]

    total_matches = count_vulnerabilities(
        search_term=term,
        severities=severities or None,
        kev_only=kev_only,
        min_cvss=min_cvss,
        min_epss=min_epss,
    )
    df = search_vulnerabilities(
        search_term=term,
        severities=severities or None,
        kev_only=kev_only,
        min_cvss=min_cvss,
        min_epss=min_epss,
        limit=limit,
        sort_by=sort_by,
    )

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Matching CVEs", f"{total_matches:,}")
    k2.metric("Rows Displayed", f"{len(df):,}")
    k3.metric("Min CVSS Filter", f"{min_cvss:.1f}" if min_cvss > 0 else "Any")
    k4.metric("Min EPSS Filter", f"{min_epss * 100:.0f}%" if min_epss > 0 else "Any")

    if not df.empty:
        st.dataframe(
            df,
            width="stretch",
            hide_index=True,
            column_config={
                "cvss_score": st.column_config.NumberColumn("CVSS", format="%.1f"),
                "epss_score": st.column_config.NumberColumn("EPSS", format="%.5f"),
                "percentile": st.column_config.NumberColumn("Percentile", format="%.4f"),
                "is_kev": st.column_config.CheckboxColumn("KEV"),
                "source_url": st.column_config.LinkColumn("NVD Link", display_text="Open"),
            },
        )
    else:
        st.info("No vulnerabilities match the selected filters. Try lowering Min CVSS / Min EPSS or clearing filters.")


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
        elif selected_page == "Software Inventory":
            render_software_inventory()
        elif selected_page == "Risk & Forecast":
            render_risk_posture_forecast()
        elif selected_page == "Risk Scenarios":
            render_risk_scenarios()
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
