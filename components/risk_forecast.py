"""
Risk Posture & Forecast page powered 100% by real MySQL time-series data.

Mirrors the clean dual-axis grouped-bar forecast aesthetic (solid violet + amber bars
for historical observations, diagonal hatched violet + amber bars for future forecasts,
and dashed trend lines) while adapting cleanly to CYBERPULSE's dark command-center theme.
"""

from __future__ import annotations

import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st

from analytics.forecasting import build_monthly_forecast
from dashboard.queries import get_forecast_filter_options, get_risk_posture_timeseries

DATASET_OPTIONS = [
    "CISA KEV Additions (2021–2026)",
    "NVD Published CVEs (All Synced)",
]
WINDOW_OPTIONS = {
    "Last 12 months": 12,
    "Last 24 months": 24,
    "Last 36 months": 36,
    "All available": None,
}
MODEL_OPTIONS = [
    "Exponential Smoothing (ETS)",
    "Moving Average (3-mo)",
]
HORIZON_OPTIONS = [3, 4, 6]


def render_risk_posture_forecast() -> None:
    """Render the real-data Risk Posture & Forecast page with refresh-safe filters."""
    options = get_forecast_filter_options()
    vendor_options = ["All"] + options["kev_vendors"]
    severity_options = ["All"] + options["severities"]

    # Restore filters from URL query params so F5 browser refreshes preserve them
    if "rf_dataset" not in st.session_state:
        qp_ds = st.query_params.get("rf_dataset", DATASET_OPTIONS[0])
        st.session_state["rf_dataset"] = qp_ds if qp_ds in DATASET_OPTIONS else DATASET_OPTIONS[0]
    if "rf_window" not in st.session_state:
        qp_win = st.query_params.get("rf_window", "Last 12 months")
        st.session_state["rf_window"] = qp_win if qp_win in WINDOW_OPTIONS else "Last 12 months"
    if "rf_vendor" not in st.session_state:
        qp_v = st.query_params.get("rf_vendor", "All")
        st.session_state["rf_vendor"] = qp_v if qp_v in vendor_options else "All"
    if "rf_sev" not in st.session_state:
        qp_s = st.query_params.get("rf_sev", "All")
        st.session_state["rf_sev"] = qp_s if qp_s in severity_options else "All"
    if "rf_model" not in st.session_state:
        qp_m = st.query_params.get("rf_model", MODEL_OPTIONS[0])
        st.session_state["rf_model"] = qp_m if qp_m in MODEL_OPTIONS else MODEL_OPTIONS[0]
    if "rf_horizon" not in st.session_state:
        try:
            qp_h = int(st.query_params.get("rf_horizon", "4"))
        except ValueError:
            qp_h = 4
        st.session_state["rf_horizon"] = qp_h if qp_h in HORIZON_OPTIONS else 4

    def _reset_filters() -> None:
        st.session_state["rf_dataset"] = DATASET_OPTIONS[0]
        st.session_state["rf_window"] = "Last 12 months"
        st.session_state["rf_vendor"] = "All"
        st.session_state["rf_sev"] = "All"
        st.session_state["rf_model"] = MODEL_OPTIONS[0]
        st.session_state["rf_horizon"] = 4
        for key in ("rf_dataset", "rf_window", "rf_vendor", "rf_sev", "rf_model", "rf_horizon"):
            if key in st.query_params:
                del st.query_params[key]

    st.title("Risk Posture and Forecast")
    st.caption(
        "Historical catalog trends and statistical volume/severity forecasting from live MySQL records. "
        "Forecasts do NOT predict future cyberattacks."
    )

    # Top filter bar matching reference layout
    with st.container(border=True):
        c1, c2, c3, c4, c5, c6, c7 = st.columns([1.8, 1.15, 1.15, 1.0, 1.55, 0.85, 0.72])
        with c1:
            dataset = st.selectbox("Dataset", DATASET_OPTIONS, key="rf_dataset")
        with c2:
            window_label = st.selectbox("Date Window", list(WINDOW_OPTIONS.keys()), key="rf_window")
        with c3:
            vendor = st.selectbox(
                "Vendor (KEV)",
                vendor_options,
                key="rf_vendor",
                disabled=(dataset != DATASET_OPTIONS[0]),
            )
        with c4:
            severity = st.selectbox(
                "Severity (NVD)",
                severity_options,
                key="rf_sev",
                disabled=(dataset == DATASET_OPTIONS[0]),
            )
        with c5:
            model_name = st.selectbox("Forecast Model", MODEL_OPTIONS, key="rf_model")
        with c6:
            horizon = st.selectbox("Horizon (mo)", HORIZON_OPTIONS, key="rf_horizon")
        with c7:
            st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
            st.button("Reset", key="rf_reset_btn", on_click=_reset_filters, width="stretch")

    # Sync URL query params for refresh persistence
    for key, val, default in [
        ("rf_dataset", dataset, DATASET_OPTIONS[0]),
        ("rf_window", window_label, "Last 12 months"),
        ("rf_vendor", vendor, "All"),
        ("rf_sev", severity, "All"),
        ("rf_model", model_name, MODEL_OPTIONS[0]),
        ("rf_horizon", str(horizon), "4"),
    ]:
        if val != default:
            if st.query_params.get(key) != val:
                st.query_params[key] = val
        elif key in st.query_params:
            del st.query_params[key]

    is_kev_mode = dataset == DATASET_OPTIONS[0]
    raw_df = get_risk_posture_timeseries(
        dataset=dataset,
        months_window=WINDOW_OPTIONS[window_label],
        vendor=vendor,
        severity=severity,
    )

    if is_kev_mode:
        primary_label = "Ransomware-Known KEVs"
        secondary_label = "Total KEV Additions"
        fc_bundle = build_monthly_forecast(
            raw_df,
            date_col="month",
            primary_col="primary_metric",
            secondary_col="secondary_metric",
            horizon=horizon,
            model_name=model_name,
            primary_bounds=(0.0, 10_000.0),
            secondary_bounds=(0.0, 100_000.0),
            primary_round=0,
            secondary_round=0,
        )
        primary_fmt = lambda v: f"{int(round(v))}"
    else:
        primary_label = "Avg. CVSS Base Score"
        secondary_label = "No. of CVEs"
        fc_bundle = build_monthly_forecast(
            raw_df,
            date_col="month",
            primary_col="primary_metric",
            secondary_col="secondary_metric",
            horizon=horizon,
            model_name=model_name,
            primary_bounds=(0.0, 10.0),
            secondary_bounds=(0.0, 100_000.0),
            primary_round=1,
            secondary_round=0,
        )
        primary_fmt = lambda v: f"{float(v):.1f}"

    combined = fc_bundle["combined"]
    metrics = fc_bundle["metrics"]
    holdout = fc_bundle["holdout_months"]

    if combined.empty:
        st.info("Not enough historical monthly records match your current filter selection to generate a forecast.")
        return

    # KPI Summary Row (real metrics only)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Historical Months", f"{len(raw_df):,}")
    k2.metric("Forecast Horizon", f"{horizon} months")
    k3.metric(
        f"{primary_label} MAE",
        f"{metrics['primary_mae']:.2f}" if metrics["primary_mae"] is not None else "N/A",
        help=f"Chronological holdout: last {holdout} month(s)." if holdout else "Need >=5 months for holdout evaluation.",
    )
    k4.metric(
        f"{secondary_label} MAE",
        f"{metrics['secondary_mae']:.2f}" if metrics["secondary_mae"] is not None else "N/A",
        help=f"Chronological holdout: last {holdout} month(s). RMSE: {metrics['secondary_rmse']}" if holdout else "Need >=5 months for holdout evaluation.",
    )

    # Dual-axis grouped bar + hatched forecast + dashed trend lines chart
    hist = combined[~combined["is_forecast"]]
    fc = combined[combined["is_forecast"]]

    fig = make_subplots(specs=[[{"secondary_y": True}]])

    # Actual Primary (Solid Violet)
    fig.add_trace(
        go.Bar(
            x=hist["label"],
            y=hist["primary_val"],
            name=primary_label,
            marker=dict(color="#7c5ce6", line=dict(color="#a78bfa", width=0.8)),
            text=[primary_fmt(v) for v in hist["primary_val"]],
            textposition="outside",
            textfont=dict(color="#e2e8f0", size=11),
            offsetgroup="primary",
        ),
        secondary_y=False,
    )

    # Forecast Primary (Hatched Violet)
    fig.add_trace(
        go.Bar(
            x=fc["label"],
            y=fc["primary_val"],
            name=f"{primary_label} (Forecast)",
            marker=dict(
                color="rgba(124, 92, 230, 0.22)",
                line=dict(color="#a78bfa", width=1.4),
                pattern=dict(shape="/", fgcolor="#a78bfa", solidity=0.28),
            ),
            text=[primary_fmt(v) for v in fc["primary_val"]],
            textposition="outside",
            textfont=dict(color="#c4b5fd", size=11),
            offsetgroup="primary",
        ),
        secondary_y=False,
    )

    # Actual Secondary (Solid Amber/Gold)
    fig.add_trace(
        go.Bar(
            x=hist["label"],
            y=hist["secondary_val"],
            name=secondary_label,
            marker=dict(color="#f5c249", line=dict(color="#fde68a", width=0.6)),
            text=[f"{int(round(v))}" for v in hist["secondary_val"]],
            textposition="outside",
            textfont=dict(color="#fef08a", size=11),
            offsetgroup="secondary",
        ),
        secondary_y=True,
    )

    # Forecast Secondary (Hatched Amber/Gold)
    fig.add_trace(
        go.Bar(
            x=fc["label"],
            y=fc["secondary_val"],
            name=f"{secondary_label} (Forecast)",
            marker=dict(
                color="rgba(245, 194, 73, 0.16)",
                line=dict(color="#f5c249", width=1.4),
                pattern=dict(shape="/", fgcolor="#f5c249", solidity=0.28),
            ),
            text=[f"{int(round(v))}" for v in fc["secondary_val"]],
            textposition="outside",
            textfont=dict(color="#fde68a", size=11),
            offsetgroup="secondary",
        ),
        secondary_y=True,
    )

    # Dashed trend lines matching reference
    fig.add_trace(
        go.Scatter(
            x=combined["label"],
            y=combined["primary_trend"],
            name=f"Trend: {primary_label}",
            mode="lines",
            line=dict(color="#a78bfa", width=1.8, dash="dash"),
            hoverinfo="skip",
        ),
        secondary_y=False,
    )
    fig.add_trace(
        go.Scatter(
            x=combined["label"],
            y=combined["secondary_trend"],
            name=f"Trend: {secondary_label}",
            mode="lines",
            line=dict(color="#eab308", width=1.8, dash="dash"),
            hoverinfo="skip",
        ),
        secondary_y=True,
    )

    fig.update_layout(
        template="plotly_dark",
        barmode="group",
        bargap=0.22,
        bargroupgap=0.06,
        paper_bgcolor="#090e1c",
        plot_bgcolor="#090e1c",
        height=490,
        margin=dict(t=58, b=42, l=56, r=56),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.03,
            xanchor="center",
            x=0.5,
            font=dict(size=11, color="#cbd5e1"),
        ),
        xaxis=dict(
            title="",
            showgrid=False,
            tickfont=dict(size=11, color="#94a3b8"),
            categoryorder="array",
            categoryarray=list(combined["label"]),
        ),
    )
    fig.update_yaxes(
        title_text=primary_label,
        secondary_y=False,
        gridcolor="rgba(148, 163, 184, 0.10)",
        rangemode="tozero",
        tickfont=dict(size=11, color="#c4b5fd"),
    )
    fig.update_yaxes(
        title_text=secondary_label,
        secondary_y=True,
        showgrid=False,
        rangemode="tozero",
        tickfont=dict(size=11, color="#fde68a"),
    )

    with st.container(border=True):
        st.plotly_chart(fig, width="stretch")

    if not is_kev_mode:
        st.info(
            "Note: Your current NVD table contains the initial batch of 6,000 oldest CVEs (1988–2001) "
            "plus 10 enriched 2026 KEV CVEs. Running Phase 2 incremental NVD sync will populate continuous "
            "2025–2026 monthly CVSS data."
        )

    with st.expander("View Underlying Data & Export CSV", expanded=False):
        export_df = combined[["month", "is_forecast", "primary_val", "secondary_val"]].rename(
            columns={
                "month": "Month",
                "is_forecast": "Is Forecast",
                "primary_val": primary_label,
                "secondary_val": secondary_label,
            }
        )
        st.dataframe(export_df, width="stretch", hide_index=True)
        st.download_button(
            "Download Forecast CSV",
            data=export_df.to_csv(index=False).encode("utf-8"),
            file_name="cyberpulse_risk_forecast.csv",
            mime="text/csv",
        )
