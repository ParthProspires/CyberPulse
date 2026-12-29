
import os
import time
import requests
from dotenv import load_dotenv

from sqlalchemy import text
from database.connection import engine
from ingestion.nvd_collector import save_vulnerabilities

load_dotenv()

NVD_API_URL = os.getenv("NVD_API_URL")

if not NVD_API_URL:
    raise ValueError("Please configure NVD_API_URL in .env")


def get_missing_kev_ids(limit=10):

    query = text("""
        SELECT k.cve_id
        FROM kev_records k
        LEFT JOIN vulnerabilities v
            ON k.cve_id = v.cve_id
        WHERE v.cve_id IS NULL
        ORDER BY k.date_added DESC
        LIMIT :limit
    """)

    with engine.connect() as connection:
        return connection.execute(
            query, {"limit": limit}
        ).scalars().all()


def enrich_kev_vulnerabilities(limit=10):

    missing_ids = get_missing_kev_ids(limit)

    print("Missing KEV CVEs selected:", len(missing_ids))

    enriched = 0
    not_found = 0

    for index, cve_id in enumerate(missing_ids):

        print(f"Fetching {index + 1}/{len(missing_ids)}: {cve_id}")

        try:
            response = requests.get(
                NVD_API_URL,
                params={"cveId": cve_id},
                timeout=30
            )

            if response.status_code == 404:
                print("CVE not found in NVD:", cve_id)
                not_found += 1
                continue

            response.raise_for_status()

            records = response.json().get("vulnerabilities", [])

            if records:
                save_vulnerabilities(records)
                enriched += 1
                print("Successfully enriched:", cve_id)
            else:
                not_found += 1
                print("No NVD record returned:", cve_id)

        except requests.RequestException as error:
            print("NVD request failed:", error)
            print("Stopping to avoid skipping records.")
            break

        # Unauthenticated NVD API rate-limit protection.
        if index < len(missing_ids) - 1:
            time.sleep(7)

    print("\nKEV ENRICHMENT SUMMARY")
    print("Successfully enriched:", enriched)
    print("Not found:", not_found)


if __name__ == "__main__":
    enrich_kev_vulnerabilities(limit=10)
