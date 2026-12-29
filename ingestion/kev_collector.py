
import os
import requests
from dotenv import load_dotenv
from sqlalchemy import text

from database.connection import engine

load_dotenv()

KEV_API_URL = os.getenv("KEV_API_URL")

if not KEV_API_URL:
    raise ValueError("Please configure KEV_API_URL in .env")


def fetch_kev_records():
    response = requests.get(KEV_API_URL, timeout=30)
    response.raise_for_status()

    data = response.json()
    records = data.get("vulnerabilities", [])

    print("Total KEV records fetched:", len(records))

    return records


def save_kev_records(records):

    sql = text("""
        INSERT INTO kev_records (
            cve_id,
            vendor_project,
            product,
            date_added,
            due_date,
            required_action,
            known_ransomware_campaign_use
        )
        VALUES (
            :cve_id,
            :vendor_project,
            :product,
            :date_added,
            :due_date,
            :required_action,
            :ransomware_use
        )
        ON DUPLICATE KEY UPDATE
            vendor_project = VALUES(vendor_project),
            product = VALUES(product),
            date_added = VALUES(date_added),
            due_date = VALUES(due_date),
            required_action = VALUES(required_action),
            known_ransomware_campaign_use =
                VALUES(known_ransomware_campaign_use)
    """)

    rows = []

    for item in records:
        rows.append({
            "cve_id": item.get("cveID"),
            "vendor_project": item.get("vendorProject"),
            "product": item.get("product"),
            "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"),
            "required_action": item.get("requiredAction"),
            "ransomware_use": item.get(
                "knownRansomwareCampaignUse"
            )
        })

    if rows:
        with engine.begin() as connection:
            connection.execute(sql, rows)

    print("KEV records saved or updated:", len(rows))


if __name__ == "__main__":
    try:
        records = fetch_kev_records()
        save_kev_records(records)

        print("CISA KEV ingestion completed successfully!")

    except Exception as error:
        print("KEV ingestion failed:", error)
