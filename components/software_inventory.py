"""
Software Inventory & CVE Scanner page powered 100% by real MySQL inventory and NVD/CPE data.

Inspired by the sleek dark SecurePME 'Inventaire Logiciels' layout:
  - Top header with Scan CVEs (runs real cpe_matcher) & Refresh actions
  - 4 clean dark KPI cards
  - Expandable open-CVEs review banner
  - Search + Environment + Status filter bar (URL-persisted across refreshes)
  - High-contrast dark inventory table with warning/unmatched icons, source badges & counts
  - Manual real-asset entry & validated CSV import (never inserts dummy data)
"""

from __future__ import annotations

import html

import pandas as pd
import streamlit as st

from dashboard.queries import (
    add_organization_asset,
    get_software_inventory_data,
    run_live_cve_scan,
)

REQUIRED_CSV_COLUMNS = {"asset_name", "vendor", "product", "version", "criticality"}
MAX_CSV_BYTES = 2 * 1024 * 1024  # 2 MB


def _inject_inventory_styles() -> None:
    st.markdown(
        """
        <style>
        .inv-kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 14px;
            margin: 10px 0 14px 0;
        }
        @media (max-width: 1100px) {
            .inv-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }
        .inv-kpi {
            background: linear-gradient(180deg, #0d1424 0%, #090e1c 100%);
            border: 1px solid #1e2a45;
            border-radius: 12px;
            padding: 15px 18px;
        }
        .inv-kpi-val {
            font-size: 1.75rem;
            font-weight: 600;
            line-height: 1.15;
            letter-spacing: -0.02em;
            font-variant-numeric: tabular-nums;
            color: #f8fafc;
        }
        .inv-kpi-lbl {
            font-size: 0.78rem;
            color: #8b98b8;
            margin-top: 4px;
        }
        .inv-table-wrap {
            background: #0a1020;
            border: 1px solid #1c2740;
            border-radius: 12px;
            overflow-x: auto;
            margin-top: 10px;
        }
        .inv-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.82rem;
        }
        .inv-table th {
            text-align: left;
            font-size: 0.75rem;
            font-weight: 500;
            color: #8b98b8;
            padding: 11px 14px;
            border-bottom: 1px solid #1c2740;
            background: rgba(13, 20, 38, 0.85);
            white-space: nowrap;
        }
        .inv-table td {
            padding: 11px 14px;
            border-bottom: 1px solid rgba(30, 41, 59, 0.72);
            color: #cbd5e1;
            vertical-align: middle;
        }
        .inv-table tr:last-child td { border-bottom: none; }
        .inv-table tr:hover td { background: rgba(37, 99, 235, 0.05); }
        .inv-sw {
            display: flex;
            align-items: center;
            gap: 9px;
            font-weight: 500;
            color: #f1f5f9;
        }
        .inv-ver-hit {
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 0.77rem;
            color: #fb7185;
        }
        .inv-ver-ok {
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 0.77rem;
            color: #64748b;
        }
        .inv-badge {
            display: inline-block;
            font-size: 0.69rem;
            font-weight: 500;
            padding: 2px 9px;
            border-radius: 999px;
            white-space: nowrap;
        }
        .inv-src-demo {
            background: rgba(100, 116, 139, 0.20);
            color: #94a3b8;
            border: 1px solid rgba(100, 116, 139, 0.35);
        }
        .inv-src-real {
            background: rgba(37, 99, 235, 0.16);
            color: #60a5fa;
            border: 1px solid rgba(59, 130, 246, 0.35);
        }
        .inv-cve-hit {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 24px;
            padding: 2px 7px;
            border-radius: 6px;
            font-size: 0.74rem;
            font-weight: 600;
            background: rgba(239, 68, 68, 0.18);
            color: #f87171;
            border: 1px solid rgba(239, 68, 68, 0.40);
        }
        .inv-cve-zero {
            font-size: 0.76rem;
            color: #34d399;
            font-weight: 500;
        }
        .inv-risk-hit {
            font-size: 0.78rem;
            font-weight: 600;
            color: #fbbf24;
        }
        .inv-risk-none {
            font-size: 0.76rem;
            color: #475569;
        }
        .inv-action-review {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 7px;
            font-size: 0.72rem;
            font-weight: 600;
            color: #fb923c;
            background: rgba(249, 115, 22, 0.14);
            border: 1px solid rgba(249, 115, 22, 0.38);
        }
        .inv-action-verify {
            font-size: 0.72rem;
            color: #64748b;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_software_inventory() -> None:
    """Render the live Software Inventory & CVE matching page."""
    _inject_inventory_styles()

    # Load base options first so query_params restoration can validate environment
    base = get_software_inventory_data()
    env_options = ["All"] + base["environments"]
    status_options = ["All", "Matched / Under Review", "Unmatched"]

    if "inv_q" not in st.session_state:
        st.session_state["inv_q"] = st.query_params.get("inv_q", "")
    if "inv_env" not in st.session_state:
        qp_env = st.query_params.get("inv_env", "All")
        st.session_state["inv_env"] = qp_env if qp_env in env_options else "All"
    if "inv_status" not in st.session_state:
        qp_status = st.query_params.get("inv_status", "All")
        st.session_state["inv_status"] = qp_status if qp_status in status_options else "All"

    # ---- Header + Action Buttons ----
    h_left, h_scan, h_refresh = st.columns([5.2, 1.35, 1.15])
    kpis = base["kpis"]
    with h_left:
        st.markdown(
            f"""
            <h1 style="margin:0;padding:0;font-size:1.75rem;">Software Inventory</h1>
            <div style="color:#8b98b8;font-size:0.86rem;margin-top:3px;">
              {kpis['total_software']:,} software assets across {kpis['total_envs']:,} environment(s)
              &mdash; {kpis['vulnerable_software']:,} with matched CVE records requiring review
            </div>
            """,
            unsafe_allow_html=True,
        )
    with h_scan:
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        if st.button("🛡️ Scan CVEs", type="primary", width="stretch"):
            with st.spinner("Running real CPE matcher against NVD records..."):
                synced = run_live_cve_scan()
            st.success(f"CPE scan completed — {synced:,} match record(s) updated.")
            st.rerun()
    with h_refresh:
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        if st.button("↻ Refresh", key="inv_refresh_btn", width="stretch"):
            st.rerun()

    # ---- 4 KPI Cards ----
    st.markdown(
        f"""
        <div class="inv-kpi-grid">
          <div class="inv-kpi">
            <div class="inv-kpi-val">{kpis['total_software']:,}</div>
            <div class="inv-kpi-lbl">Installed Software / Assets</div>
          </div>
          <div class="inv-kpi">
            <div class="inv-kpi-val">{kpis['total_envs']:,}</div>
            <div class="inv-kpi-lbl">Environments Tracked</div>
          </div>
          <div class="inv-kpi">
            <div class="inv-kpi-val" style="color:#f87171;">{kpis['vulnerable_software']:,}</div>
            <div class="inv-kpi-lbl">Assets With CVE Matches</div>
          </div>
          <div class="inv-kpi">
            <div class="inv-kpi-val">
              <span style="color:#ef4444;">{kpis['critical_cves']:,}</span>
              <span style="color:#fb923c;font-size:1.15rem;font-weight:500;"> + {kpis['high_cves']:,}</span>
            </div>
            <div class="inv-kpi-lbl">Critical + High Matched CVEs</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # ---- Expandable Open CVEs Banner ----
    open_df = base["open_matches"]
    banner_label = (
        f"⚠ {kpis['total_open_cves']:,} open CVE match(es) requiring review — click for details"
        if kpis["total_open_cves"] > 0
        else "No open CVE matches found in the currently synced NVD/CPE dataset"
    )
    with st.expander(banner_label, expanded=False):
        if not open_df.empty:
            st.dataframe(
                open_df,
                width="stretch",
                hide_index=True,
                column_config={
                    "cvss_score": st.column_config.NumberColumn("CVSS", format="%.1f"),
                    "source_url": st.column_config.LinkColumn("NVD", display_text="Open"),
                },
            )
        else:
            st.info(
                "No matches exist yet. Click 'Scan CVEs' after adding real software assets or "
                "running incremental NVD ingestion."
            )

    # ---- Search & Filter Bar ----
    f1, f2, f3 = st.columns([3.2, 1.3, 1.3])
    with f1:
        q = st.text_input(
            "Search software",
            placeholder="Search software, vendor, product, or version...",
            label_visibility="collapsed",
            key="inv_q",
        )
    with f2:
        selected_env = st.selectbox(
            "Environment",
            env_options,
            label_visibility="collapsed",
            key="inv_env",
        )
    with f3:
        selected_status = st.selectbox(
            "Status",
            status_options,
            label_visibility="collapsed",
            key="inv_status",
        )

    # Sync filters into URL query params so F5 refresh keeps them
    for key, val, default in [
        ("inv_q", q.strip(), ""),
        ("inv_env", selected_env, "All"),
        ("inv_status", selected_status, "All"),
    ]:
        if val != default:
            if st.query_params.get(key) != val:
                st.query_params[key] = val
        elif key in st.query_params:
            del st.query_params[key]

    filtered_data = get_software_inventory_data(
        search_term=q,
        environment=selected_env,
        status_filter=selected_status,
    )
    inv_df = filtered_data["inventory"]

    # ---- Styled Dark Inventory Table ----
    if not inv_df.empty:
        rows_html = []
        for _, row in inv_df.iterrows():
            hits = int(row["cve_count"])
            has_hits = hits > 0
            icon_html = (
                "<span style='color:#f87171;font-size:0.9rem;'>&#9888;</span>"
                if has_hits
                else "<span style='color:#34d399;font-size:0.88rem;'>&#128737;</span>"
            )
            ver_cls = "inv-ver-hit" if has_hits else "inv-ver-ok"
            src_pill = (
                "<span class='inv-badge inv-src-demo'>demo db</span>"
                if int(row["is_demo"]) == 1
                else "<span class='inv-badge inv-src-real'>user db</span>"
            )
            cve_cell = (
                f"<span class='inv-cve-hit'>{hits}</span>"
                if has_hits
                else "<span class='inv-cve-zero'>0</span>"
            )
            if row["max_risk_score"] is not None and pd.notna(row["max_risk_score"]):
                risk_cell = f"<span class='inv-risk-hit'>{float(row['max_risk_score']):.0f}/100</span>"
            elif has_hits:
                risk_cell = "<span class='inv-risk-hit'>Review</span>"
            else:
                risk_cell = "<span class='inv-risk-none'>&mdash;</span>"

            action_cell = (
                "<span class='inv-action-review'>Review CVEs</span>"
                if has_hits
                else "<span class='inv-action-verify'>Unmatched</span>"
            )
            rows_html.append(
                "<tr>"
                f"<td><div class='inv-sw'>{icon_html}"
                f"<div><div>{html.escape(str(row['asset_name']))}</div>"
                f"<div style='font-size:0.71rem;color:#64748b;'>{html.escape(str(row['product']))} &middot; {html.escape(str(row['criticality']))}</div></div></div></td>"
                f"<td class='{ver_cls}'>{html.escape(str(row['version']))}</td>"
                f"<td>{html.escape(str(row['vendor']))}</td>"
                f"<td><div>{html.escape(str(row['environment']))}</div>"
                f"<div style='font-size:0.71rem;color:#64748b;'>{html.escape(str(row['asset_type']))}</div></td>"
                f"<td>{src_pill}</td>"
                f"<td>{cve_cell}</td>"
                f"<td>{risk_cell}</td>"
                f"<td>{action_cell}</td>"
                "</tr>"
            )

        st.markdown(
            "<div class='inv-table-wrap'><table class='inv-table'><thead><tr>"
            "<th>Software / Asset</th><th>Version</th><th>Vendor</th><th>Environment</th>"
            "<th>Source</th><th>CVEs</th><th>Risk</th><th>Action</th>"
            "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table></div>",
            unsafe_allow_html=True,
        )
    else:
        st.info("No software assets match your current search or filter.")

    st.caption(
        "Unmatched assets are NOT automatically guaranteed safe — they reflect no CPE match found "
        "in the currently synced NVD dataset. Records tagged 'demo db' are initial academic sample rows."
    )

    # ---- Add Real Software Asset / CSV Import ----
    with st.expander("Add Real Software Asset or Import CSV", expanded=False):
        tab_manual, tab_csv = st.tabs(["Manual Entry", "Import CSV"])

        with tab_manual:
            with st.form("add_real_asset_form", clear_on_submit=True):
                c1, c2 = st.columns(2)
                with c1:
                    a_name = st.text_input("Asset Name *", placeholder="e.g. Production Nginx Proxy")
                    a_vendor = st.text_input("Vendor *", placeholder="e.g. F5 / Apache / Microsoft")
                    a_product = st.text_input("Product *", placeholder="e.g. nginx / HTTP Server")
                    a_version = st.text_input("Installed Version", placeholder="e.g. 1.24.0")
                with c2:
                    a_type = st.text_input("Asset Type", value="Application")
                    a_crit = st.selectbox("Business Criticality", ["Critical", "High", "Medium", "Low"], index=1)
                    a_exp = st.selectbox("Exposure", ["Internet-Facing", "Internal"], index=1)
                    a_env = st.text_input("Environment", value="Production")

                submitted = st.form_submit_button("Add Real Asset to MySQL")
                if submitted:
                    try:
                        add_organization_asset(
                            asset_name=a_name,
                            vendor=a_vendor,
                            product=a_product,
                            version=a_version,
                            asset_type=a_type,
                            criticality=a_crit,
                            exposure=a_exp,
                            environment=a_env,
                        )
                        st.success(f"Added '{a_name}'. Click 'Scan CVEs' above to evaluate matches.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Could not add asset: {exc}")

        with tab_csv:
            st.caption(
                "Required CSV columns: `asset_name, vendor, product, version, criticality` "
                "(optional: `asset_type, exposure, environment`). Max file size: 2 MB."
            )
            uploaded = st.file_uploader("Upload Software Inventory CSV", type=["csv"])
            if uploaded is not None:
                if uploaded.size > MAX_CSV_BYTES:
                    st.error("File exceeds the 2 MB limit.")
                else:
                    try:
                        csv_df = pd.read_csv(uploaded)
                        cols_lower = {c.strip().lower(): c for c in csv_df.columns}
                        missing = REQUIRED_CSV_COLUMNS - set(cols_lower.keys())
                        if missing:
                            st.error(f"Missing required column(s): {', '.join(sorted(missing))}")
                        else:
                            st.dataframe(csv_df.head(10), width="stretch", hide_index=True)
                            if st.button("Import Validated CSV Rows"):
                                imported = 0
                                skipped = 0
                                for _, r in csv_df.iterrows():
                                    try:
                                        add_organization_asset(
                                            asset_name=str(r[cols_lower["asset_name"]]),
                                            vendor=str(r[cols_lower["vendor"]]),
                                            product=str(r[cols_lower["product"]]),
                                            version=str(r[cols_lower["version"]]),
                                            criticality=str(r[cols_lower["criticality"]]),
                                            asset_type=str(r[cols_lower["asset_type"]]) if "asset_type" in cols_lower else "Application",
                                            exposure=str(r[cols_lower["exposure"]]) if "exposure" in cols_lower else "Internal",
                                            environment=str(r[cols_lower["environment"]]) if "environment" in cols_lower else "Production",
                                        )
                                        imported += 1
                                    except Exception:
                                        skipped += 1
                                st.success(f"Imported {imported} asset(s) ({skipped} skipped). Click 'Scan CVEs' to match.")
                                st.rerun()
                    except Exception as exc:
                        st.error(f"Invalid CSV file: {exc}")
