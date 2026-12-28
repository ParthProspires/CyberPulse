
import streamlit as st
import plotly.express as px

from dashboard.queries import (
    get_dashboard_metrics,
    get_severity_distribution,
    get_top_epss,
    get_recent_kev,
    get_asset_matches
)

st.set_page_config(
    page_title="CYBERPULSE | Threat Intelligence",
    page_icon="🛡️",
    layout="wide"
)

# Custom styling
st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
    color: #e2e8f0;
}
[data-testid="stMetric"] {
    background-color: #151f32;
    padding: 20px;
    border: 1px solid #26354d;
    border-radius: 12px;
}
[data-testid="stMetricLabel"] {
    color: #94a3b8;
}
[data-testid="stMetricValue"] {
    color: #38bdf8;
}
h1, h2, h3 {
    color: #e2e8f0;
}
</style>
""", unsafe_allow_html=True)

# Header
st.title("🛡️ CYBERPULSE")
st.caption("GLOBAL CYBER THREAT INTELLIGENCE & BUSINESS RISK PLATFORM")

st.divider()

# Load database metrics
try:
    metrics = get_dashboard_metrics()

    # KPI Cards
    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Vulnerabilities", f"{metrics['total_vulnerabilities']:,}")
    col2.metric("CISA KEV Records", f"{metrics['known_exploited']:,}")
    col3.metric("Organization Assets", metrics["organization_assets"])
    col4.metric("Needs Review", metrics["needs_review"])

    st.divider()

    # Dashboard sections
    tab1, tab2, tab3, tab4 = st.tabs([
        "📊 Overview",
        "🔍 EPSS Intelligence",
        "🚨 KEV Intelligence",
        "🖥️ Asset Analysis"
    ])

    with tab1:
        st.subheader("Vulnerability Severity Distribution")

        severity_df = get_severity_distribution()

        if not severity_df.empty:
            fig = px.pie(
                severity_df,
                names="severity",
                values="total",
                hole=0.55,
                title="CVSS Severity Breakdown"
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#0b1120",
                plot_bgcolor="#0b1120"
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No severity data available.")

    with tab2:
        st.subheader("Top 10 EPSS Scores")

        epss_df = get_top_epss()

        if not epss_df.empty:
            st.dataframe(
                epss_df,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No EPSS data available.")

    with tab3:
        st.subheader("CISA Known Exploited Vulnerabilities")

        kev_df = get_recent_kev()

        if not kev_df.empty:
            st.dataframe(
                kev_df,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No KEV records available.")

    with tab4:
        st.subheader("Organization Asset Matching")

        st.caption("Demo inventory — replace with real organization data before operational use.")

        match_df = get_asset_matches()

        if not match_df.empty:
            st.dataframe(
                match_df,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No asset matching records available.")

        st.metric(
            "Candidate Matches",
            metrics["candidate_matches"]
        )

        st.warning(
            "Current matches require manual review. "
            "They are not confirmed vulnerability findings."
        )

except Exception as e:
    st.error(f"Dashboard loading failed: {e}")
    st.info("Check your MySQL connection and database tables.")
