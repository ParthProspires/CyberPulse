
import pandas as pd
from sqlalchemy import text

from database.connection import engine


def get_dashboard_metrics():

    queries = {
        "total_vulnerabilities": """
            SELECT COUNT(*) FROM vulnerabilities
        """,

        "known_exploited": """
            SELECT COUNT(*) FROM kev_records
        """,

        "organization_assets": """
            SELECT COUNT(*) FROM organization_assets
        """,

        "candidate_matches": """
            SELECT COUNT(*)
            FROM asset_vulnerability_matches
            WHERE match_status = 'candidate_match'
        """,

        "needs_review": """
            SELECT COUNT(*)
            FROM asset_vulnerability_matches
            WHERE match_status = 'needs_review'
        """
    }

    metrics = {}

    with engine.connect() as connection:

        for key, query in queries.items():
            metrics[key] = connection.execute(
                text(query)
            ).scalar() or 0

    return metrics


def get_severity_distribution():

    query = """
        SELECT severity, COUNT(*) AS total
        FROM vulnerabilities
        GROUP BY severity
        ORDER BY total DESC
    """

    with engine.connect() as connection:
        return pd.read_sql(text(query), connection)


def get_top_epss():

    query = """
        SELECT
            cve_id,
            description,
            epss_score,
            percentile
        FROM unified_vulnerability_intelligence
        WHERE epss_score IS NOT NULL
        ORDER BY epss_score DESC
        LIMIT 10
    """

    with engine.connect() as connection:
        return pd.read_sql(text(query), connection)


def get_recent_kev():

    query = """
        SELECT
            cve_id,
            vendor_project,
            product,
            date_added,
            due_date
        FROM kev_records
        ORDER BY date_added DESC
        LIMIT 10
    """

    with engine.connect() as connection:
        return pd.read_sql(text(query), connection)


def get_asset_matches():

    query = """
        SELECT
            a.asset_name,
            a.product,
            a.version,
            m.cve_id,
            m.match_status,
            m.evidence_count,
            m.match_reason
        FROM asset_vulnerability_matches m
        INNER JOIN organization_assets a
            ON m.asset_id = a.asset_id
        ORDER BY m.evaluated_at DESC
    """

    with engine.connect() as connection:
        return pd.read_sql(text(query), connection)


def get_command_center_snapshot():
    """Return live real-world metrics powering the Command Center hero panel."""
    with engine.connect() as connection:
        total_cves = connection.execute(
            text("SELECT COUNT(*) FROM vulnerabilities")
        ).scalar() or 0

        kev_total = connection.execute(
            text("SELECT COUNT(*) FROM kev_records")
        ).scalar() or 0

        kev_ransomware = connection.execute(
            text(
                """
                SELECT COUNT(*) FROM kev_records
                WHERE known_ransomware_campaign_use = 'Known'
                """
            )
        ).scalar() or 0

        epss_scored = connection.execute(
            text("SELECT COUNT(DISTINCT cve_id) FROM epss_history")
        ).scalar() or 0

        epss_high = connection.execute(
            text(
                """
                SELECT COUNT(*) FROM unified_vulnerability_intelligence
                WHERE epss_score >= 0.5
                """
            )
        ).scalar() or 0

        epss_elevated = connection.execute(
            text(
                """
                SELECT COUNT(*) FROM unified_vulnerability_intelligence
                WHERE epss_score >= 0.1
                """
            )
        ).scalar() or 0

        cpe_count = connection.execute(
            text("SELECT COUNT(*) FROM vulnerability_cpe_matches")
        ).scalar() or 0

        missing_cvss = connection.execute(
            text("SELECT COUNT(*) FROM vulnerabilities WHERE cvss_score IS NULL")
        ).scalar() or 0

        severity_rows = connection.execute(
            text(
                """
                SELECT COALESCE(UPPER(severity), 'UNSPECIFIED') AS sev, COUNT(*) AS total
                FROM vulnerabilities
                GROUP BY sev
                """
            )
        ).fetchall()

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNSPECIFIED": 0}
        for sev, total in severity_rows:
            if sev in severity_counts:
                severity_counts[sev] = int(total)
            else:
                severity_counts["UNSPECIFIED"] += int(total)

        org_assets = connection.execute(
            text("SELECT COUNT(*) FROM assets")
        ).scalar() or 0

        demo_org_count = connection.execute(
            text("SELECT COUNT(*) FROM organizations WHERE is_demo = 1")
        ).scalar() or 0

        match_rows = connection.execute(
            text(
                """
                SELECT match_status, COUNT(*) AS total
                FROM asset_vulnerabilities
                GROUP BY match_status
                """
            )
        ).fetchall()

        match_counts = {"confirmed": 0, "possible": 0, "unmatched": 0}
        for status, total in match_rows:
            if status in match_counts:
                match_counts[status] = int(total)

        matched_asset_ids = connection.execute(
            text("SELECT COUNT(DISTINCT asset_id) FROM asset_vulnerabilities")
        ).scalar() or 0

        unmatched_assets = max(0, int(org_assets) - int(matched_asset_ids))

        latest_epss_date = connection.execute(
            text("SELECT MAX(score_date) FROM epss_history")
        ).scalar()

        latest_kev_date = connection.execute(
            text("SELECT MAX(date_added) FROM kev_records")
        ).scalar()

        latest_vuln_mod = connection.execute(
            text("SELECT MAX(last_modified) FROM vulnerabilities")
        ).scalar()

        last_sync = connection.execute(
            text(
                """
                SELECT MAX(finished_at) FROM sync_logs
                WHERE status = 'success'
                """
            )
        ).scalar()

    return {
        "total_cves": int(total_cves),
        "kev_total": int(kev_total),
        "kev_ransomware": int(kev_ransomware),
        "epss_scored": int(epss_scored),
        "epss_high": int(epss_high),
        "epss_elevated": int(epss_elevated),
        "cpe_count": int(cpe_count),
        "missing_cvss": int(missing_cvss),
        "severity": severity_counts,
        "org_assets": int(org_assets),
        "demo_org_active": bool(demo_org_count),
        "matches": match_counts,
        "total_matches": int(match_counts["confirmed"] + match_counts["possible"]),
        "unmatched_assets": int(unmatched_assets),
        "latest_epss_date": str(latest_epss_date) if latest_epss_date else "—",
        "latest_kev_date": str(latest_kev_date) if latest_kev_date else "—",
        "latest_vuln_mod": str(latest_vuln_mod) if latest_vuln_mod else "—",
        "last_sync": str(last_sync) if last_sync else "Not logged yet",
    }


def get_epss_distribution():
    """Return EPSS score distribution buckets from the latest snapshot."""
    query = """
        SELECT
            CASE
                WHEN epss_score >= 0.7 THEN '0.70 – 1.00 (Very High)'
                WHEN epss_score >= 0.5 THEN '0.50 – 0.69 (High)'
                WHEN epss_score >= 0.1 THEN '0.10 – 0.49 (Elevated)'
                WHEN epss_score >= 0.01 THEN '0.01 – 0.09 (Low)'
                ELSE '< 0.01 (Minimal)'
            END AS epss_bucket,
            COUNT(*) AS total
        FROM unified_vulnerability_intelligence
        WHERE epss_score IS NOT NULL
        GROUP BY epss_bucket
        ORDER BY MIN(epss_score) DESC
    """
    with engine.connect() as connection:
        return pd.read_sql(text(query), connection)


def get_kev_ransomware_breakdown():
    """Return CISA KEV ransomware campaign usage counts."""
    query = """
        SELECT
            COALESCE(NULLIF(known_ransomware_campaign_use, ''), 'Unknown') AS ransomware_use,
            COUNT(*) AS total
        FROM kev_records
        GROUP BY ransomware_use
        ORDER BY total DESC
    """
    with engine.connect() as connection:
        return pd.read_sql(text(query), connection)


def _build_vuln_filters(
    search_term: str = "",
    severities: list[str] | None = None,
    kev_only: bool = False,
    min_cvss: float = 0.0,
    min_epss: float = 0.0,
) -> tuple[str, dict]:
    """Build parameterized WHERE clause and bind values for vulnerability filtering."""
    clauses = ["1 = 1"]
    params: dict = {}

    term = (search_term or "").strip()
    if term:
        clauses.append(
            "(cve_id LIKE :term OR description LIKE :term OR vendor_project LIKE :term OR product LIKE :term)"
        )
        params["term"] = f"%{term}%"

    if severities:
        placeholders = []
        for idx, sev in enumerate(severities):
            key = f"sev_{idx}"
            placeholders.append(f":{key}")
            params[key] = sev
        clauses.append(
            f"COALESCE(UPPER(severity), 'UNSPECIFIED') IN ({', '.join(placeholders)})"
        )

    if kev_only:
        clauses.append("is_kev = 1")

    if min_cvss > 0:
        clauses.append("cvss_score >= :min_cvss")
        params["min_cvss"] = float(min_cvss)

    if min_epss > 0:
        clauses.append("epss_score >= :min_epss")
        params["min_epss"] = float(min_epss)

    return " AND ".join(clauses), params


def count_vulnerabilities(
    search_term: str = "",
    severities: list[str] | None = None,
    kev_only: bool = False,
    min_cvss: float = 0.0,
    min_epss: float = 0.0,
) -> int:
    """Return exact total number of vulnerabilities matching the current filters."""
    where_sql, params = _build_vuln_filters(
        search_term=search_term,
        severities=severities,
        kev_only=kev_only,
        min_cvss=min_cvss,
        min_epss=min_epss,
    )
    query = f"SELECT COUNT(*) FROM unified_vulnerability_intelligence WHERE {where_sql}"
    with engine.connect() as connection:
        return int(connection.execute(text(query), params).scalar() or 0)


_VULN_SORT_CLAUSES = {
    "Highest CVSS": "COALESCE(cvss_score, -1) DESC, COALESCE(epss_score, -1) DESC, published_date DESC",
    "Highest EPSS": "COALESCE(epss_score, -1) DESC, COALESCE(cvss_score, -1) DESC, published_date DESC",
    "Newest Published": "published_date DESC, COALESCE(cvss_score, -1) DESC",
    "Lowest CVSS": "cvss_score IS NULL, cvss_score ASC, COALESCE(epss_score, -1) DESC",
}


def search_vulnerabilities(
    search_term: str = "",
    severities: list[str] | None = None,
    kev_only: bool = False,
    min_cvss: float = 0.0,
    min_epss: float = 0.0,
    limit: int = 100,
    sort_by: str = "Highest CVSS",
):
    """Search and filter real vulnerabilities safely with parameterized SQL."""
    where_sql, params = _build_vuln_filters(
        search_term=search_term,
        severities=severities,
        kev_only=kev_only,
        min_cvss=min_cvss,
        min_epss=min_epss,
    )
    params["limit"] = int(limit)
    order_sql = _VULN_SORT_CLAUSES.get(sort_by, _VULN_SORT_CLAUSES["Highest CVSS"])

    query = f"""
        SELECT
            cve_id,
            cvss_score,
            COALESCE(severity, 'UNSPECIFIED') AS severity,
            epss_score,
            percentile,
            is_kev,
            vendor_project,
            product,
            published_date,
            description,
            source_url
        FROM unified_vulnerability_intelligence
        WHERE {where_sql}
        ORDER BY {order_sql}
        LIMIT :limit
    """
    with engine.connect() as connection:
        return pd.read_sql(text(query), connection, params=params)


def get_data_status():
    """Return configured data sources and recent synchronization logs."""
    with engine.connect() as connection:
        sources_df = pd.read_sql(
            text(
                """
                SELECT
                    source_code,
                    name,
                    refresh_interval_hours,
                    last_successful_sync,
                    is_active
                FROM data_sources
                ORDER BY source_id
                """
            ),
            connection,
        )
        logs_df = pd.read_sql(
            text(
                """
                SELECT
                    ds.source_code,
                    sl.sync_mode,
                    sl.started_at,
                    sl.finished_at,
                    sl.status,
                    sl.records_fetched,
                    sl.records_inserted,
                    sl.records_updated,
                    sl.error_message
                FROM sync_logs sl
                INNER JOIN data_sources ds ON sl.source_id = ds.source_id
                ORDER BY sl.started_at DESC
                LIMIT 25
                """
            ),
            connection,
        )
    return sources_df, logs_df


def get_security_overview_data():
    """Return real-world datasets powering the Security Overview bento dashboard."""
    with engine.connect() as connection:
        # Monthly KEV additions split by ransomware usage (real CISA feed)
        kev_trend_df = pd.read_sql(
            text(
                """
                SELECT
                    DATE_FORMAT(date_added, '%Y-%m') AS month,
                    SUM(CASE WHEN known_ransomware_campaign_use = 'Known' THEN 1 ELSE 0 END) AS ransomware_known,
                    SUM(CASE WHEN COALESCE(known_ransomware_campaign_use, 'Unknown') <> 'Known' THEN 1 ELSE 0 END) AS ransomware_unknown,
                    COUNT(*) AS total
                FROM kev_records
                WHERE date_added IS NOT NULL
                GROUP BY month
                ORDER BY month
                """
            ),
            connection,
        )

        # Top affected vendors in CISA KEV (real vendor concentration — no fake geo map)
        vendor_df = pd.read_sql(
            text(
                """
                SELECT
                    COALESCE(NULLIF(vendor_project, ''), 'Unknown') AS vendor,
                    SUM(CASE WHEN known_ransomware_campaign_use = 'Known' THEN 1 ELSE 0 END) AS ransomware_known,
                    SUM(CASE WHEN COALESCE(known_ransomware_campaign_use, 'Unknown') <> 'Known' THEN 1 ELSE 0 END) AS other_kev,
                    COUNT(*) AS total
                FROM kev_records
                GROUP BY vendor
                ORDER BY total DESC
                LIMIT 12
                """
            ),
            connection,
        )

        # Recent KEV threats (Top Active Threats table)
        recent_kev_df = pd.read_sql(
            text(
                """
                SELECT
                    cve_id,
                    vendor_project,
                    product,
                    COALESCE(NULLIF(known_ransomware_campaign_use, ''), 'Unknown') AS ransomware,
                    date_added,
                    due_date
                FROM kev_records
                ORDER BY date_added DESC
                LIMIT 6
                """
            ),
            connection,
        )

        # Recent Critical & High CVEs (Right alert-style feed)
        crit_high_feed_df = pd.read_sql(
            text(
                """
                SELECT
                    cve_id,
                    UPPER(severity) AS severity,
                    cvss_score,
                    epss_score,
                    is_kev,
                    published_date,
                    LEFT(description, 95) AS summary
                FROM unified_vulnerability_intelligence
                WHERE UPPER(severity) IN ('CRITICAL', 'HIGH')
                ORDER BY
                    CASE UPPER(severity) WHEN 'CRITICAL' THEN 0 ELSE 1 END,
                    COALESCE(epss_score, -1) DESC,
                    COALESCE(cvss_score, -1) DESC
                LIMIT 6
                """
            ),
            connection,
        )

        # Top Vulnerabilities table (CVSS + EPSS + KEV)
        top_vulns_df = pd.read_sql(
            text(
                """
                SELECT
                    cve_id,
                    cvss_score,
                    COALESCE(UPPER(severity), 'UNSPECIFIED') AS severity,
                    epss_score,
                    is_kev
                FROM unified_vulnerability_intelligence
                WHERE cvss_score IS NOT NULL
                ORDER BY cvss_score DESC, COALESCE(epss_score, -1) DESC
                LIMIT 6
                """
            ),
            connection,
        )

        # High-EPSS threat feed (bottom right)
        epss_feed_df = pd.read_sql(
            text(
                """
                SELECT
                    cve_id,
                    epss_score,
                    percentile,
                    epss_score_date,
                    is_kev,
                    LEFT(description, 88) AS summary
                FROM unified_vulnerability_intelligence
                WHERE epss_score IS NOT NULL
                ORDER BY epss_score DESC
                LIMIT 5
                """
            ),
            connection,
        )

        # Organization assets summary (explicitly flags demo assets)
        assets_df = pd.read_sql(
            text(
                """
                SELECT
                    a.asset_name,
                    a.product,
                    a.version,
                    a.criticality,
                    a.exposure,
                    a.is_demo,
                    COUNT(av.match_id) AS match_count
                FROM assets a
                LEFT JOIN asset_vulnerabilities av ON a.asset_id = av.asset_id
                GROUP BY a.asset_id, a.asset_name, a.product, a.version, a.criticality, a.exposure, a.is_demo
                ORDER BY match_count DESC, a.asset_name
                LIMIT 6
                """
            ),
            connection,
        )

        # Recent enrichment / vulnerability activity table
        activity_df = pd.read_sql(
            text(
                """
                SELECT
                    v.last_modified,
                    v.cve_id,
                    COALESCE(k.vendor_project, 'NVD') AS source,
                    COALESCE(k.product, '—') AS target_product,
                    COALESCE(UPPER(v.severity), 'UNSPECIFIED') AS severity,
                    v.cvss_score,
                    CASE WHEN k.cve_id IS NOT NULL THEN 'KEV + NVD' ELSE 'NVD' END AS feed
                FROM vulnerabilities v
                LEFT JOIN kev_records k ON v.cve_id = k.cve_id
                ORDER BY v.last_modified DESC
                LIMIT 6
                """
            ),
            connection,
        )

        # Real data-quality counts for computed insights
        kev_not_in_nvd = connection.execute(
            text(
                """
                SELECT COUNT(*)
                FROM kev_records k
                LEFT JOIN vulnerabilities v ON k.cve_id = v.cve_id
                WHERE v.cve_id IS NULL
                """
            )
        ).scalar() or 0

        kev_in_nvd = connection.execute(
            text(
                """
                SELECT COUNT(*)
                FROM kev_records k
                INNER JOIN vulnerabilities v ON k.cve_id = v.cve_id
                """
            )
        ).scalar() or 0

        risk_scored = connection.execute(
            text("SELECT COUNT(*) FROM risk_assessments")
        ).scalar() or 0

        missing_epss = connection.execute(
            text(
                """
                SELECT COUNT(*)
                FROM unified_vulnerability_intelligence
                WHERE epss_score IS NULL
                """
            )
        ).scalar() or 0

        snapshot = get_command_center_snapshot()

    return {
        "snapshot": snapshot,
        "kev_trend": kev_trend_df,
        "vendors": vendor_df,
        "recent_kev": recent_kev_df,
        "crit_high_feed": crit_high_feed_df,
        "top_vulns": top_vulns_df,
        "epss_feed": epss_feed_df,
        "assets": assets_df,
        "activity": activity_df,
        "kev_not_in_nvd": int(kev_not_in_nvd),
        "kev_in_nvd": int(kev_in_nvd),
        "risk_scored": int(risk_scored),
        "missing_epss": int(missing_epss),
    }


def _sync_legacy_matches_to_normalized() -> int:
    """Copy latest asset_vulnerability_matches rows into asset_vulnerabilities safely."""
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM asset_vulnerabilities"))
        result = connection.execute(
            text(
                """
                INSERT INTO asset_vulnerabilities (
                    asset_id,
                    cve_id,
                    match_status,
                    match_confidence,
                    evidence_count,
                    match_reason,
                    evidence_details,
                    matcher_version,
                    evaluated_at
                )
                SELECT
                    a.asset_id,
                    m.cve_id,
                    CASE
                        WHEN m.match_status = 'candidate_match' THEN 'confirmed'
                        WHEN m.match_status = 'needs_review' THEN 'possible'
                        ELSE 'unmatched'
                    END,
                    CASE
                        WHEN m.match_status = 'candidate_match' THEN 100.00
                        WHEN m.match_status = 'needs_review' THEN 50.00
                        ELSE 0.00
                    END,
                    m.evidence_count,
                    m.match_reason,
                    m.evidence_details,
                    m.matcher_version,
                    m.evaluated_at
                FROM asset_vulnerability_matches m
                INNER JOIN assets a ON a.legacy_asset_id = m.asset_id
                """
            )
        )
        return int(result.rowcount or 0)


def run_live_cve_scan() -> int:
    """Run the real CPE matcher against MySQL and sync results to asset_vulnerabilities."""
    from matching.cpe_matcher import find_matches

    find_matches()
    return _sync_legacy_matches_to_normalized()


def get_software_inventory_data(
    search_term: str = "",
    environment: str = "All",
    status_filter: str = "All",
):
    """Return real-world software inventory KPIs, filtered asset rows, and open CVE matches."""
    with engine.connect() as connection:
        envs = [
            row[0]
            for row in connection.execute(
                text(
                    """
                    SELECT DISTINCT COALESCE(NULLIF(environment, ''), 'Unspecified') AS env
                    FROM assets
                    ORDER BY env
                    """
                )
            ).fetchall()
        ]

        full_df = pd.read_sql(
            text(
                """
                SELECT
                    a.asset_id,
                    a.asset_name,
                    COALESCE(NULLIF(a.vendor, ''), 'Unknown') AS vendor,
                    a.product,
                    COALESCE(NULLIF(a.version, ''), '—') AS version,
                    COALESCE(NULLIF(a.asset_type, ''), 'Software') AS asset_type,
                    COALESCE(NULLIF(a.criticality, ''), 'Medium') AS criticality,
                    COALESCE(NULLIF(a.exposure, ''), 'Unknown') AS exposure,
                    COALESCE(NULLIF(a.environment, ''), 'Unspecified') AS environment,
                    a.is_demo,
                    o.org_name,
                    COUNT(DISTINCT av.cve_id) AS cve_count,
                    SUM(CASE WHEN UPPER(v.severity) = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_cves,
                    SUM(CASE WHEN UPPER(v.severity) = 'HIGH' THEN 1 ELSE 0 END) AS high_cves,
                    MAX(ra.overall_risk_score) AS max_risk_score
                FROM assets a
                INNER JOIN organizations o ON a.org_id = o.org_id
                LEFT JOIN asset_vulnerabilities av ON a.asset_id = av.asset_id
                LEFT JOIN vulnerabilities v ON av.cve_id = v.cve_id
                LEFT JOIN risk_assessments ra ON av.match_id = ra.match_id
                GROUP BY
                    a.asset_id, a.asset_name, a.vendor, a.product, a.version,
                    a.asset_type, a.criticality, a.exposure, a.environment,
                    a.is_demo, o.org_name
                ORDER BY cve_count DESC, critical_cves DESC, high_cves DESC, a.asset_name ASC
                """
            ),
            connection,
        )

        open_matches_df = pd.read_sql(
            text(
                """
                SELECT
                    a.asset_name,
                    a.vendor,
                    a.product,
                    a.version,
                    av.cve_id,
                    COALESCE(UPPER(v.severity), 'UNSPECIFIED') AS severity,
                    v.cvss_score,
                    av.match_status,
                    av.evidence_count,
                    av.match_reason,
                    v.source_url
                FROM asset_vulnerabilities av
                INNER JOIN assets a ON av.asset_id = a.asset_id
                INNER JOIN vulnerabilities v ON av.cve_id = v.cve_id
                ORDER BY
                    CASE COALESCE(UPPER(v.severity), 'UNSPECIFIED')
                        WHEN 'CRITICAL' THEN 0
                        WHEN 'HIGH' THEN 1
                        WHEN 'MEDIUM' THEN 2
                        WHEN 'LOW' THEN 3
                        ELSE 4
                    END,
                    COALESCE(v.cvss_score, -1) DESC,
                    a.asset_name ASC
                """
            ),
            connection,
        )

    total_software = int(len(full_df))
    total_envs = int(len(envs))
    vulnerable_software = int((full_df["cve_count"] > 0).sum()) if not full_df.empty else 0
    total_crit = int(open_matches_df["severity"].eq("CRITICAL").sum()) if not open_matches_df.empty else 0
    total_high = int(open_matches_df["severity"].eq("HIGH").sum()) if not open_matches_df.empty else 0
    total_open_cves = int(len(open_matches_df))

    filtered = full_df.copy()
    term = (search_term or "").strip().lower()
    if term and not filtered.empty:
        mask = (
            filtered["asset_name"].str.lower().str.contains(term, na=False, regex=False)
            | filtered["vendor"].str.lower().str.contains(term, na=False, regex=False)
            | filtered["product"].str.lower().str.contains(term, na=False, regex=False)
            | filtered["version"].str.lower().str.contains(term, na=False, regex=False)
        )
        filtered = filtered[mask]

    if environment and environment != "All" and not filtered.empty:
        filtered = filtered[filtered["environment"] == environment]

    if status_filter == "Matched / Under Review" and not filtered.empty:
        filtered = filtered[filtered["cve_count"] > 0]
    elif status_filter == "Unmatched" and not filtered.empty:
        filtered = filtered[filtered["cve_count"] == 0]

    return {
        "kpis": {
            "total_software": total_software,
            "total_envs": total_envs,
            "vulnerable_software": vulnerable_software,
            "critical_cves": total_crit,
            "high_cves": total_high,
            "total_open_cves": total_open_cves,
        },
        "environments": envs,
        "inventory": filtered.reset_index(drop=True),
        "open_matches": open_matches_df,
    }


def add_organization_asset(
    asset_name: str,
    vendor: str,
    product: str,
    version: str,
    asset_type: str = "Application",
    criticality: str = "Medium",
    exposure: str = "Internal",
    environment: str = "Production",
) -> None:
    """Insert a real user-supplied software asset into MySQL (is_demo = 0)."""
    clean_name = asset_name.strip()
    clean_vendor = vendor.strip()
    clean_product = product.strip()
    clean_version = version.strip()
    if not clean_name or not clean_product:
        raise ValueError("Asset Name and Product are required.")

    valid_crit = {"Critical", "High", "Medium", "Low"}
    norm_crit = criticality.strip().title()
    if norm_crit not in valid_crit:
        raise ValueError(f"Criticality must be one of {sorted(valid_crit)}.")

    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT IGNORE INTO organizations (org_name, industry, description, is_demo)
                VALUES ('Organization Inventory', 'User Provided', 'Real software assets added by the user.', 0)
                """
            )
        )
        org_id = connection.execute(
            text("SELECT org_id FROM organizations WHERE org_name = 'Organization Inventory' LIMIT 1")
        ).scalar()

        legacy_res = connection.execute(
            text(
                """
                INSERT INTO organization_assets (
                    asset_name, vendor, product, version, asset_type, criticality, exposure, environment
                )
                VALUES (
                    :asset_name, :vendor, :product, :version, :asset_type, :criticality, :exposure, :environment
                )
                """
            ),
            {
                "asset_name": clean_name,
                "vendor": clean_vendor or None,
                "product": clean_product,
                "version": clean_version or None,
                "asset_type": asset_type.strip() or "Application",
                "criticality": norm_crit,
                "exposure": exposure.strip() or "Internal",
                "environment": environment.strip() or "Production",
            },
        )
        legacy_id = legacy_res.lastrowid

        connection.execute(
            text(
                """
                INSERT INTO assets (
                    org_id, legacy_asset_id, asset_name, vendor, product, version,
                    asset_type, criticality, exposure, environment, is_demo
                )
                VALUES (
                    :org_id, :legacy_asset_id, :asset_name, :vendor, :product, :version,
                    :asset_type, :criticality, :exposure, :environment, 0
                )
                """
            ),
            {
                "org_id": org_id,
                "legacy_asset_id": legacy_id,
                "asset_name": clean_name,
                "vendor": clean_vendor or None,
                "product": clean_product,
                "version": clean_version or None,
                "asset_type": asset_type.strip() or "Application",
                "criticality": norm_crit,
                "exposure": exposure.strip() or "Internal",
                "environment": environment.strip() or "Production",
            },
        )


def get_forecast_filter_options():
    """Return real vendor and severity filter options for Risk Posture & Forecast."""
    with engine.connect() as connection:
        kev_vendors = [
            row[0]
            for row in connection.execute(
                text(
                    """
                    SELECT DISTINCT vendor_project
                    FROM kev_records
                    WHERE vendor_project IS NOT NULL AND vendor_project <> ''
                    ORDER BY vendor_project
                    """
                )
            ).fetchall()
        ]
        severities = [
            row[0]
            for row in connection.execute(
                text(
                    """
                    SELECT DISTINCT UPPER(severity) AS sev
                    FROM vulnerabilities
                    WHERE severity IS NOT NULL AND severity <> ''
                    ORDER BY sev
                    """
                )
            ).fetchall()
        ]
    return {"kev_vendors": kev_vendors, "severities": severities}


def get_risk_posture_timeseries(
    dataset: str = "CISA KEV Additions (2021–2026)",
    months_window: int | None = 12,
    vendor: str = "All",
    severity: str = "All",
):
    """Return real monthly time-series data for the Risk Posture & Forecast chart."""
    params: dict = {}

    if dataset == "CISA KEV Additions (2021–2026)":
        clauses = ["k.date_added IS NOT NULL"]
        if vendor and vendor != "All":
            clauses.append("k.vendor_project = :vendor")
            params["vendor"] = vendor
        where_sql = " AND ".join(clauses)
        query = f"""
            SELECT
                DATE_FORMAT(k.date_added, '%Y-%m') AS month,
                SUM(CASE WHEN k.known_ransomware_campaign_use = 'Known' THEN 1 ELSE 0 END) AS primary_metric,
                COUNT(*) AS secondary_metric
            FROM kev_records k
            WHERE {where_sql}
            GROUP BY month
            ORDER BY month
        """
    else:
        clauses = ["published_date IS NOT NULL"]
        if severity and severity != "All":
            clauses.append("UPPER(severity) = :severity")
            params["severity"] = severity.upper()
        where_sql = " AND ".join(clauses)
        query = f"""
            SELECT
                DATE_FORMAT(published_date, '%Y-%m') AS month,
                AVG(cvss_score) AS primary_metric,
                COUNT(*) AS secondary_metric
            FROM vulnerabilities
            WHERE {where_sql}
            GROUP BY month
            ORDER BY month
        """

    with engine.connect() as connection:
        df = pd.read_sql(text(query), connection, params=params)

    if df.empty:
        return df

    df["primary_metric"] = pd.to_numeric(df["primary_metric"], errors="coerce")
    df["secondary_metric"] = pd.to_numeric(df["secondary_metric"], errors="coerce").fillna(0)
    if dataset != "CISA KEV Additions (2021–2026)":
        df = df.dropna(subset=["primary_metric"])

    if months_window and len(df) > months_window:
        df = df.tail(months_window).reset_index(drop=True)

    return df.reset_index(drop=True)


def get_risk_scenarios_data():
    """Return real-world vulnerability and asset-match datasets for Risk Scenarios."""
    with engine.connect() as connection:
        epss_dates = [
            str(r[0])
            for r in connection.execute(
                text(
                    """
                    SELECT DISTINCT score_date
                    FROM epss_history
                    ORDER BY score_date DESC
                    LIMIT 10
                    """
                )
            ).fetchall()
        ]

        all_df = pd.read_sql(
            text(
                """
                SELECT
                    u.cve_id,
                    u.cvss_score,
                    COALESCE(UPPER(u.severity), 'UNSPECIFIED') AS severity,
                    u.epss_score,
                    u.percentile,
                    u.is_kev,
                    COALESCE(NULLIF(u.known_ransomware_campaign_use, ''), 'Unknown') AS ransomware_use,
                    COALESCE(NULLIF(u.vendor_project, ''), '') AS vendor_project,
                    COALESCE(NULLIF(u.product, ''), '') AS product,
                    LEFT(COALESCE(u.description, ''), 120) AS summary,
                    u.source_url,
                    u.epss_score_date,
                    COALESCE(m.match_cnt, 0) AS asset_match_count
                FROM unified_vulnerability_intelligence u
                LEFT JOIN (
                    SELECT cve_id, COUNT(*) AS match_cnt
                    FROM asset_vulnerabilities
                    GROUP BY cve_id
                ) m ON u.cve_id = m.cve_id
                WHERE u.cvss_score IS NOT NULL
                  AND u.epss_score IS NOT NULL
                ORDER BY u.epss_score DESC, u.cvss_score DESC
                """
            ),
            connection,
        )

        asset_matches_df = pd.read_sql(
            text(
                """
                SELECT
                    a.asset_name,
                    a.vendor,
                    a.product,
                    a.version,
                    a.criticality,
                    a.exposure,
                    a.is_demo,
                    av.cve_id,
                    av.match_status,
                    COALESCE(av.match_confidence, 50.0) AS match_confidence,
                    u.cvss_score,
                    u.epss_score,
                    u.percentile,
                    u.is_kev,
                    LEFT(COALESCE(u.description, ''), 120) AS summary,
                    u.source_url
                FROM asset_vulnerabilities av
                INNER JOIN assets a ON av.asset_id = a.asset_id
                INNER JOIN unified_vulnerability_intelligence u ON av.cve_id = u.cve_id
                WHERE u.cvss_score IS NOT NULL
                  AND u.epss_score IS NOT NULL
                ORDER BY u.epss_score DESC, u.cvss_score DESC
                """
            ),
            connection,
        )

    if not all_df.empty:
        all_df["cvss_score"] = pd.to_numeric(all_df["cvss_score"], errors="coerce")
        all_df["epss_score"] = pd.to_numeric(all_df["epss_score"], errors="coerce")
        all_df["percentile"] = pd.to_numeric(all_df["percentile"], errors="coerce")

    if not asset_matches_df.empty:
        asset_matches_df["cvss_score"] = pd.to_numeric(asset_matches_df["cvss_score"], errors="coerce")
        asset_matches_df["epss_score"] = pd.to_numeric(asset_matches_df["epss_score"], errors="coerce")
        asset_matches_df["match_confidence"] = pd.to_numeric(
            asset_matches_df["match_confidence"], errors="coerce"
        ).fillna(50.0)

    counts = {
        "all": int(len(all_df)),
        "kev": int((all_df["is_kev"] == 1).sum()) if not all_df.empty else 0,
        "ransomware": int((all_df["ransomware_use"] == "Known").sum()) if not all_df.empty else 0,
        "high_epss": int((all_df["epss_score"] >= 0.5).sum()) if not all_df.empty else 0,
        "asset_matches": int(len(asset_matches_df)),
    }

    return {
        "all": all_df,
        "asset_matches": asset_matches_df,
        "counts": counts,
        "epss_dates": epss_dates,
    }
