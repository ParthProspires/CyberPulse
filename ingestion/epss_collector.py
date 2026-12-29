
import os
import requests
import gzip
import csv
import io

from datetime import date
from dotenv import load_dotenv
from sqlalchemy import text

from database.connection import engine

load_dotenv()

EPSS_CSV_URL = os.getenv("EPSS_CSV_URL")

if not EPSS_CSV_URL:
    raise ValueError("Please configure EPSS_CSV_URL in .env")


def fetch_epss_scores():
    print("Downloading complete EPSS dataset...")

    response = requests.get(EPSS_CSV_URL, timeout=120)
    response.raise_for_status()

    csv_data = gzip.decompress(response.content).decode("utf-8")

    csv_lines = [
    line for line in io.StringIO(csv_data)
    if not line.startswith("#")
    ]

    reader = csv.DictReader(csv_lines)
    print("CSV columns:", reader.fieldnames)
    records = list(reader)

    print("Total EPSS records downloaded:", len(records))

    return records


def save_epss_scores(records):

    with engine.connect() as connection:
        existing_cves = set(
            connection.execute(
                text("SELECT cve_id FROM vulnerabilities")
            ).scalars().all()
        )

    rows = []

    for item in records:
        cve_id = item.get("cve")

        if cve_id in existing_cves:
            rows.append({
                "cve_id": cve_id,
                "score_date": date.today(),
                "epss_score": float(item["epss"]),
                "percentile": float(item["percentile"])
            })

    print("Matching NVD vulnerabilities:", len(rows))

    sql = text("""
        INSERT INTO epss_history
        (cve_id, score_date, epss_score, percentile)
        VALUES
        (:cve_id, :score_date, :epss_score, :percentile)
        ON DUPLICATE KEY UPDATE
            epss_score = VALUES(epss_score),
            percentile = VALUES(percentile)
    """)

    if rows:
        with engine.begin() as connection:
            connection.execute(sql, rows)

    print("EPSS records saved:", len(rows))


if __name__ == "__main__":

    try:
        records = fetch_epss_scores()
        save_epss_scores(records)

        print("EPSS ingestion completed successfully!")

    except Exception as error:
        print("EPSS ingestion failed:", error)
