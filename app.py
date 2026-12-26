
import streamlit as st

st.set_page_config(
    page_title="CYBERPULSE",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ CYBERPULSE")
st.subheader("Global Cyber Threat Intelligence & Business Risk Platform")

st.markdown("""
Welcome to CYBERPULSE.

Our platform transforms global vulnerability intelligence
into actionable business risk insights.
""")

st.divider()

col1, col2, col3 = st.columns(3)

col1.metric("Total Vulnerabilities", "—")
col2.metric("Known Exploited Vulnerabilities", "—")
col3.metric("Organization Risks", "—")

st.info("Project initialized. Real cybersecurity data integration is our next step.")
