
import requests
from datetime import datetime, timezone
from sqlalchemy import text

from database.connection import engine

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_date(value):
    if not value:
        return None

    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def extract_cvss(cve):
    metrics = cve.get("metrics", {})

    # Prefer newer CVSS versions
    for metric_name in ["cvssMetricV40", "cvssMetricV31",
                        "cvssMetricV30", "cvssMetricV2"]:

        metric_list = metrics.get(metric_name, [])

        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})

            score = cvss_data.get("baseScore")
            severity = (
                cvss_data.get("baseSeverity")
                or metric_list[0].get("baseSeverity")
            )

            return score, severity

    return None, None


def fetch_vulnerabilities(results_per_page=20):

    params = {
        "resultsPerPage": results_per_page,
        "startIndex": 0
    }

    response = requests.get(
        NVD_API_URL,
        params=params,
        timeout=30
    )

    response.raise_for_status()

    data = response.json()
    records = data.get("vulnerabilities", [])

    print("Total NVD records:", data.get("totalResults", 0))
    print("Records fetched:", len(records))

    return records


def save_vulnerabilities(records):

    sql = text("""
        INSERT INTO vulnerabilities (
            cve_id,
            description,
            published_date,
            last_modified,
            cvss_score,
            severity,
            source_url
        )
        VALUES (
            :cve_id,
            :description,
            :published_date,
            :last_modified,
            :cvss_score,
            :severity,
            :source_url
        )
        ON DUPLICATE KEY UPDATE
            description = VALUES(description),
            published_date = VALUES(published_date),
            last_modified = VALUES(last_modified),
            cvss_score = VALUES(cvss_score),
            severity = VALUES(severity),
            source_url = VALUES(source_url)
    """)

    rows = []

    for item in records:
        cve = item.get("cve", {})

        descriptions = cve.get("descriptions", [])

        description = next(
            (
                d.get("value")
                for d in descriptions
                if d.get("lang") == "en"
            ),
            "No English description available"
        )

        cvss_score, severity = extract_cvss(cve)

        rows.append({
            "cve_id": cve.get("id"),
            "description": description,
            "published_date": parse_date(cve.get("published")),
            "last_modified": parse_date(cve.get("lastModified")),
            "cvss_score": cvss_score,
            "severity": severity,
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}"
        })

    if rows:
        with engine.begin() as connection:
            connection.execute(sql, rows)

    print("Records saved or updated:", len(rows))


if __name__ == "__main__":

    try:
        records = fetch_vulnerabilities(results_per_page=20)
        save_vulnerabilities(records)

        print("NVD ingestion completed successfully!")

    except Exception as error:
        print("NVD ingestion failed:", error)
