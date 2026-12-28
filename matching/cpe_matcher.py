import re
import json
from collections import defaultdict

from packaging.version import Version, InvalidVersion
from sqlalchemy import text

from database.connection import engine


def normalize(value):
    """Normalize vendor and product names for comparison."""
    if not value:
        return ""
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def parse_cpe(cpe):
    """Extract relevant attributes from a CPE 2.3 string."""
    parts = cpe.split(":")

    if len(parts) < 13 or parts[0] != "cpe" or parts[1] != "2.3":
        return None

    return {
        "part": parts[2],
        "vendor": parts[3],
        "product": parts[4],
        "version": parts[5],
        "target_sw": parts[10],
        "target_hw": parts[11],
    }


def compare_versions(installed, reference):
    """
    Compare versions using packaging.
    Returns -1, 0, 1, or None if comparison is not reliable.
    """
    try:
        a = Version(str(installed))
        b = Version(str(reference))

        if a < b:
            return -1
        if a > b:
            return 1
        return 0

    except InvalidVersion:
        return None


def check_version(asset_version, cpe):
    """Evaluate exact CPE versions and supported version boundaries."""

    cpe_version = cpe["version"]

    # Unknown or unspecified installed version
    if not asset_version:
        return "needs_review", "Asset version is missing"

    # Exact version in CPE
    if cpe_version not in ("*", "-"):
        if str(asset_version).strip().casefold() == cpe_version.strip().casefold():
            return "candidate_match", "Exact CPE version match"

        return None, "Installed version differs from exact CPE version"

    # '-' is not a wildcard
    if cpe_version == "-":
        return "needs_review", "CPE version is not specified as a usable version"

    # Wildcard without boundaries is too broad
    boundaries = {
        "start_including": None,
        "start_excluding": None,
        "end_including": None,
        "end_excluding": None,
    }

    # These values are populated from the database row below.
    return "range_check", boundaries


def check_version_range(asset_version, row):
    """Check whether an installed version falls within CPE boundaries."""

    start_inc = row["version_start_including"]
    start_exc = row["version_start_excluding"]
    end_inc = row["version_end_including"]
    end_exc = row["version_end_excluding"]

    if not any([start_inc, start_exc, end_inc, end_exc]):
        return "needs_review", "Wildcard CPE has no version boundaries"

    checks = []

    if start_inc:
        result = compare_versions(asset_version, start_inc)
        if result is None:
            return "needs_review", "Could not compare start version"
        checks.append(result >= 0)

    if start_exc:
        result = compare_versions(asset_version, start_exc)
        if result is None:
            return "needs_review", "Could not compare start version"
        checks.append(result > 0)

    if end_inc:
        result = compare_versions(asset_version, end_inc)
        if result is None:
            return "needs_review", "Could not compare end version"
        checks.append(result <= 0)

    if end_exc:
        result = compare_versions(asset_version, end_exc)
        if result is None:
            return "needs_review", "Could not compare end version"
        checks.append(result < 0)

    if all(checks):
        return "candidate_match", "Installed version falls within CPE range"

    return None, "Installed version is outside CPE range"

def save_matches(results):
    """Save the latest asset-CVE matching results to MySQL."""

    with engine.begin() as connection:

        # Replace previous evaluation results with the latest run.
        connection.execute(
            text("DELETE FROM asset_vulnerability_matches")
        )

        for item in results.values():

            connection.execute(
                text("""
                    INSERT INTO asset_vulnerability_matches
                    (
                        asset_id,
                        cve_id,
                        match_status,
                        evidence_count,
                        match_reason,
                        evidence_details,
                        matcher_version
                    )
                    VALUES
                    (
                        :asset_id,
                        :cve_id,
                        :match_status,
                        :evidence_count,
                        :match_reason,
                        CAST(:evidence_details AS JSON),
                        :matcher_version
                    )
                """),
                {
                    "asset_id": item["asset_id"],
                    "cve_id": item["cve_id"],
                    "match_status": item["status"],
                    "evidence_count": item["evidence_count"],
                    "match_reason": "; ".join(sorted(item["reasons"])),
                    "evidence_details": json.dumps(
                        item["evidence_details"]
                    ),
                    "matcher_version": "1.0"
                }
            )

    print("\nDatabase: Matching results saved successfully!")

def find_matches():

    with engine.connect() as connection:

        assets = connection.execute(
            text("SELECT * FROM organization_assets")
        ).mappings().all()

        cpe_records = connection.execute(
            text("""
                SELECT *
                FROM vulnerability_cpe_matches
                WHERE vulnerable = 1
            """)
        ).mappings().all()

    results = {}

    for asset in assets:

        asset_id = asset["asset_id"]
        asset_vendor = normalize(asset["vendor"])
        asset_product = normalize(asset["product"])
        asset_version = asset["version"]

        for row in cpe_records:

            cpe = parse_cpe(row["cpe_criteria"])

            if not cpe:
                continue

            if normalize(cpe["vendor"]) != asset_vendor:
                continue

            if normalize(cpe["product"]) != asset_product:
                continue

            # Platform-specific CPEs cannot be fully checked
            # because the current inventory has no OS/platform fields.
            if (
                cpe["target_sw"] not in ("*", "-")
                or cpe["target_hw"] not in ("*", "-")
            ):
                status = "needs_review"
                reason = "CPE specifies a platform not modeled in asset inventory"

            else:
                status, reason = check_version(asset_version, cpe)

                if status == "range_check":
                    status, reason = check_version_range(asset_version, row)

            if status is None:
                continue

            key = (asset_id, row["cve_id"])

            if key not in results:
                results[key] = {
                    "asset_id": asset_id,
                    "asset_name": asset["asset_name"],
                    "product": asset["product"],
                    "version": asset_version,
                    "cve_id": row["cve_id"],
                    "status": status,
                    "reasons": set(),
                    "evidence_count": 0,
                    "evidence_details": [],
                }

            item = results[key]
            item["evidence_count"] += 1
            item["reasons"].add(reason)
            item["evidence_details"].append({
                "cpe_criteria": row["cpe_criteria"],
                "cpe_version": cpe["version"],
                "version_start_including": row["version_start_including"],
                "version_start_excluding": row["version_start_excluding"],
                "version_end_including": row["version_end_including"],
                "version_end_excluding": row["version_end_excluding"],
                "status": status,
                "reason": reason
            })

            # If any criterion needs review, retain the cautious status.
            if status == "needs_review":
                item["status"] = "needs_review"
    save_matches(results)
    print("\n========== CYBERPULSE ASSET MATCHING ==========\n")

    if not results:
        print("No candidate matches or review items found.")
        return

    for item in results.values():

        print(f"Asset       : {item['asset_name']}")
        print(f"Product     : {item['product']}")
        print(f"Version     : {item['version']}")
        print(f"CVE         : {item['cve_id']}")
        print(f"Status      : {item['status']}")
        print(f"Evidence    : {item['evidence_count']} CPE criteria")

        for reason in sorted(item["reasons"]):
            print(f"Reason      : {reason}")

        print("-" * 50)

    candidate_count = sum(
        1 for item in results.values()
        if item["status"] == "candidate_match"
    )

    review_count = sum(
        1 for item in results.values()
        if item["status"] == "needs_review"
    )

    print("\n========== MATCHING SUMMARY ==========")
    print(f"Unique asset-CVE pairs : {len(results)}")
    print(f"Candidate matches      : {candidate_count}")
    print(f"Needs manual review    : {review_count}")

    print(
        "\nNOTE: These are criterion-level candidates, "
        "not confirmed vulnerability findings."
    )


if __name__ == "__main__":
    find_matches()
