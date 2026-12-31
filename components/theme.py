"""Enterprise dark command-center CSS theme matching the CYBERPULSE design direction."""

from __future__ import annotations

import streamlit as st


def render_html(markup: str) -> None:
    """Render raw HTML without Markdown treating indented lines as code blocks."""
    cleaned = "\n".join(line.lstrip() for line in markup.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


def inject_command_center_theme() -> None:
    """Apply deep obsidian navy styling, glassy cards, and custom sidebar navigation."""
    render_html(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

        :root {
            --cp-bg: #050714;
            --cp-panel: #090d20;
            --cp-card: #0c1127;
            --cp-border: #1b2548;
            --cp-border-soft: rgba(99, 125, 210, 0.22);
            --cp-blue: #2563eb;
            --cp-blue-glow: #3b82f6;
            --cp-cyan: #38bdf8;
            --cp-red: #dc2626;
            --cp-text: #f1f5f9;
            --cp-muted: #8b98b8;
        }

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        }

        /* Global canvas */
        .stApp {
            background:
                radial-gradient(circle at 52% 28%, rgba(29, 78, 216, 0.14), transparent 46%),
                radial-gradient(circle at 82% 18%, rgba(127, 29, 29, 0.08), transparent 36%),
                #050714;
            color: var(--cp-text);
        }

        /* Hide default Streamlit chrome clutter */
        #MainMenu, footer { visibility: hidden; }
        header[data-testid="stHeader"] {
            background: transparent;
            height: 2.2rem;
        }

        .block-container {
            padding-top: 1.4rem;
            padding-bottom: 2.5rem;
            padding-left: 1.8rem;
            padding-right: 1.8rem;
            max-width: 1520px;
        }

        /* Sidebar */
        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #070a18 0%, #050712 100%);
            border-right: 1px solid #161f3d;
            width: 255px !important;
        }

        section[data-testid="stSidebar"] > div {
            padding-top: 1.15rem;
        }

        /* Brand lockup in sidebar */
        .cp-brand {
            display: flex;
            align-items: center;
            gap: 11px;
            padding: 4px 6px 18px 6px;
            margin-bottom: 6px;
        }
        .cp-brand-icon {
            width: 34px;
            height: 34px;
            border-radius: 9px;
            background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%);
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 0 22px rgba(37, 99, 235, 0.55);
        }
        .cp-brand-text {
            font-size: 1.08rem;
            font-weight: 600;
            letter-spacing: 0.02em;
            color: #f8fafc;
        }

        /* Style sidebar radio as pill navigation matching CyberX reference */
        section[data-testid="stSidebar"] div[data-testid="stRadio"] > label {
            display: none;
        }
        section[data-testid="stSidebar"] div[data-testid="stRadio"] > div {
            gap: 5px;
        }
        section[data-testid="stSidebar"] div[data-testid="stRadio"] label {
            width: 100%;
            padding: 10px 14px;
            border-radius: 999px;
            border: 1px solid transparent;
            color: #9aa7c7 !important;
            background: transparent;
            transition: all 0.18s ease;
            cursor: pointer;
            margin-bottom: 0px;
        }
        section[data-testid="stSidebar"] div[data-testid="stRadio"] label:hover {
            background: rgba(37, 99, 235, 0.09);
            color: #e2e8f0 !important;
        }
        section[data-testid="stSidebar"] div[data-testid="stRadio"] label[data-checked="true"],
        section[data-testid="stSidebar"] div[data-testid="stRadio"] label:has(input:checked) {
            background: linear-gradient(90deg, rgba(30, 58, 138, 0.55) 0%, rgba(15, 23, 52, 0.85) 100%);
            border: 1px solid rgba(96, 165, 250, 0.35);
            box-shadow: 0 0 20px rgba(37, 99, 235, 0.18);
            color: #f8fafc !important;
        }
        section[data-testid="stSidebar"] div[data-testid="stRadio"] label > div:first-child,
        section[data-testid="stSidebar"] div[data-testid="stRadio"] input[type="radio"] {
            display: none !important;
        }
        section[data-testid="stSidebar"] div[data-testid="stRadio"] p {
            font-size: 0.90rem;
            font-weight: 500;
            margin: 0;
        }

        /* Sidebar bottom status card */
        .cp-sidebar-profile {
            margin-top: 1.5rem;
            padding: 11px 13px;
            border-radius: 14px;
            background: #0b1024;
            border: 1px solid #1b2548;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .cp-avatar {
            width: 32px;
            height: 32px;
            border-radius: 999px;
            background: linear-gradient(135deg, #1d4ed8, #38bdf8);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.78rem;
            font-weight: 700;
            color: #f8fafc;
            flex-shrink: 0;
        }
        .cp-profile-meta {
            line-height: 1.25;
            overflow: hidden;
        }
        .cp-profile-name {
            font-size: 0.84rem;
            font-weight: 600;
            color: #e2e8f0;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .cp-profile-sub {
            font-size: 0.72rem;
            color: #34d399;
            display: flex;
            align-items: center;
            gap: 5px;
        }
        .cp-live-dot {
            width: 6px;
            height: 6px;
            border-radius: 50%;
            background: #34d399;
            box-shadow: 0 0 8px #34d399;
            display: inline-block;
        }

        /* Top breadcrumb bar */
        .cp-topbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 4px 2px 14px 2px;
        }
        .cp-breadcrumb {
            font-size: 0.88rem;
            color: #64748b;
            letter-spacing: 0.01em;
        }
        .cp-breadcrumb span {
            color: #e2e8f0;
            font-weight: 500;
        }
        .cp-freshness {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 6px 13px;
            border-radius: 999px;
            background: #0c1229;
            border: 1px solid #1e2a52;
            font-size: 0.76rem;
            color: #94a3b8;
        }

        /* Metric cards for sub-sections */
        [data-testid="stMetric"] {
            background: linear-gradient(180deg, #0d132b 0%, #090e20 100%);
            padding: 16px 18px;
            border: 1px solid #1c274a;
            border-radius: 14px;
        }
        [data-testid="stMetricLabel"] {
            color: #8b98b8 !important;
            font-size: 0.82rem;
        }
        [data-testid="stMetricValue"] {
            color: #f8fafc !important;
            font-weight: 600;
        }

        /* Tabs styling */
        button[data-baseweb="tab"] {
            color: #8b98b8 !important;
            font-weight: 500;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #f8fafc !important;
        }

        /* Section headers */
        h1, h2, h3 {
            color: #f1f5f9 !important;
            letter-spacing: -0.01em;
        }

        /* Subtle buttons */
        .stButton > button {
            background: #0d142e;
            color: #e2e8f0;
            border: 1px solid #243361;
            border-radius: 999px;
            font-size: 0.82rem;
            padding: 0.32rem 0.95rem;
        }
        .stButton > button:hover {
            border-color: #3b82f6;
            color: #ffffff;
            background: #14204a;
        }

        /* Dataframe border polish */
        [data-testid="stDataFrame"] {
            border: 1px solid #1b2548;
            border-radius: 12px;
            overflow: hidden;
        }
        </style>
        """
    )
