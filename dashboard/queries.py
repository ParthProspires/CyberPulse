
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
