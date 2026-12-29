
import os
import time
import requests
from datetime import datetime, timezone
from dotenv import load_dotenv
from sqlalchemy import text

from database.connection import engine

load_dotenv()

NVD_API_URL = os.getenv("NVD_API_URL")

if not NVD_API_URL:
    raise ValueError("Please configure NVD_API_URL in .env")

RESULTS_PER_PAGE = 2000
MAX_RECORDS = 6000
REQUEST_DELAY = 6


def parse_date(value):

    if not value:
        return None

    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))

    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def extract_cvss(cve):

    metrics = cve.get("metrics", {})

    for metric_name in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ]:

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


# Extract CPE records recursively from NVD configurations
def extract_cpe_matches(cve):

    matches = []

    def process_node(node):

        for item in node.get("cpeMatch", []):

            criteria = item.get("criteria")

            if not criteria:
                continue

            matches.append({
                "cve_id": cve.get("id"),
                "match_criteria_id": item.get("matchCriteriaId"),
                "cpe_criteria": criteria,
                "vulnerable": item.get("vulnerable", False),
                "version_start_including": item.get("versionStartIncluding"),
                "version_start_excluding": item.get("versionStartExcluding"),
                "version_end_including": item.get("versionEndIncluding"),
                "version_end_excluding": item.get("versionEndExcluding")
            })

        for child in node.get("nodes", []):
            process_node(child)

    for configuration in cve.get("configurations", []):

        for node in configuration.get("nodes", []):
            process_node(node)

    return matches


# Fetch NVD vulnerability records
def fetch_vulnerabilities():

    all_records = []

    start_index = 0

    print("\nStarting NVD vulnerability ingestion...\n")

    while start_index < MAX_RECORDS:

        page_size = min(
            RESULTS_PER_PAGE,
            MAX_RECORDS - start_index
        )

        params = {
            "resultsPerPage": page_size,
            "startIndex": start_index
        }

        try:

            response = requests.get(
                NVD_API_URL,
                params=params,
                timeout=60
            )

            response.raise_for_status()

            data = response.json()

            records = data.get("vulnerabilities", [])

            total_results = data.get("totalResults", 0)

            actual_page_size = data.get("resultsPerPage", len(records))

            if not records:
                print("No more records available.")
                break

            all_records.extend(records)

            print(
                f"Fetched {len(all_records)} / "
                f"{min(total_results, MAX_RECORDS)} ..."
            )

            start_index += len(records)

            if start_index >= total_results:
                break

            if start_index >= MAX_RECORDS:
                break

            if actual_page_size < page_size:
                print("Warning: API returned fewer records than requested.")

            time.sleep(REQUEST_DELAY)

        except requests.RequestException as error:

            print("\nNVD API Error:", error)

            break

    print("\nTotal records collected:", len(all_records))

    return all_records


# Save vulnerability and CPE records
def save_vulnerabilities(records):

    vulnerability_sql = text("""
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

    delete_cpe_sql = text("""
        DELETE FROM vulnerability_cpe_matches
        WHERE cve_id = :cve_id
    """)

    cpe_sql = text("""
        INSERT INTO vulnerability_cpe_matches (
            cve_id,
            match_criteria_id,
            cpe_criteria,
            vulnerable,
            version_start_including,
            version_start_excluding,
            version_end_including,
            version_end_excluding
        )
        VALUES (
            :cve_id,
            :match_criteria_id,
            :cpe_criteria,
            :vulnerable,
            :version_start_including,
            :version_start_excluding,
            :version_end_including,
            :version_end_excluding
        )
    """)

    vulnerability_rows = []
    cpe_rows = []
    processed_cve_ids = []

    for item in records:

        cve = item.get("cve", {})

        cve_id = cve.get("id")

        if not cve_id:
            continue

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

        vulnerability_rows.append({
            "cve_id": cve_id,
            "description": description,
            "published_date": parse_date(cve.get("published")),
            "last_modified": parse_date(cve.get("lastModified")),
            "cvss_score": cvss_score,
            "severity": severity,
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        })

        processed_cve_ids.append({"cve_id": cve_id})

        cpe_rows.extend(extract_cpe_matches(cve))

    if vulnerability_rows:

        with engine.begin() as connection:

            # Insert vulnerabilities first because CPE table has a foreign key
            connection.execute(
                vulnerability_sql,
                vulnerability_rows
            )

            # Remove older CPE records for refreshed CVEs
            connection.execute(
                delete_cpe_sql,
                processed_cve_ids
            )

            # Insert the latest CPE information
            if cpe_rows:

                connection.execute(
                    cpe_sql,
                    cpe_rows
                )

    print("Vulnerabilities saved:", len(vulnerability_rows))
    print("CPE records extracted:", len(cpe_rows))


if __name__ == "__main__":

    try:

        records = fetch_vulnerabilities()

        if records:

            save_vulnerabilities(records)

            print("\nNVD and CPE ingestion completed successfully!")

        else:

            print("\nNo records were collected.")

    except Exception as error:

        print("\nNVD ingestion failed:", error)
