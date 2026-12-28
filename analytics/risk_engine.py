
from sqlalchemy import text

from database.connection import engine


# CYBERPULSE custom scoring weights
WEIGHTS = {
    "cvss": 0.25,
    "epss": 0.20,
    "kev": 0.25,
    "criticality": 0.20,
    "exposure": 0.10
}

CRITICALITY_SCORES = {
    "critical": 100,
    "high": 80,
    "medium": 50,
    "low": 20
}

EXPOSURE_SCORES = {
    "internet-facing": 100,
    "internal": 40
}


def calculate_risk(cvss, epss, is_kev, criticality, exposure):
    """Calculate a transparent CYBERPULSE business risk score."""

    # Missing values must not silently become zero.
    if cvss is None:
        return None, "Missing CVSS score"

    if epss is None:
        return None, "Missing EPSS score"

    if criticality is None:
        return None, "Missing asset criticality"

    if exposure is None:
        return None, "Missing asset exposure"

    criticality_score = CRITICALITY_SCORES.get(
        criticality.lower()
    )

    exposure_score = EXPOSURE_SCORES.get(
        exposure.lower()
    )

    if criticality_score is None:
        return None, "Unknown asset criticality"

    if exposure_score is None:
        return None, "Unknown asset exposure"

    if not 0 <= float(cvss) <= 10:
        return None, "Invalid CVSS value"

    if not 0 <= float(epss) <= 1:
        return None, "Invalid EPSS value"

    # Normalize CVSS and EPSS to 0–100.
    cvss_component = float(cvss) * 10
    epss_component = float(epss) * 100

    kev_component = 100 if is_kev else 0

    score = (
        cvss_component * WEIGHTS["cvss"]
        + epss_component * WEIGHTS["epss"]
        + kev_component * WEIGHTS["kev"]
        + criticality_score * WEIGHTS["criticality"]
        + exposure_score * WEIGHTS["exposure"]
    )

    score = round(score, 2)

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 60:
        risk_level = "HIGH"
    elif score >= 35:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    components = {
        "cvss": round(cvss_component, 2),
        "epss": round(epss_component, 2),
        "kev": kev_component,
        "criticality": criticality_score,
        "exposure": exposure_score
    }

    return {
        "score": score,
        "level": risk_level,
        "components": components
    }, None


def run_risk_engine():

    print("\n========== CYBERPULSE RISK ENGINE ==========\n")

    with engine.connect() as connection:

        records = connection.execute(
            text("""
                SELECT
                    m.asset_id,
                    m.cve_id,
                    a.asset_name,
                    a.criticality,
                    a.exposure,
                    u.cvss_score,
                    u.epss_score,
                    u.is_kev

                FROM asset_vulnerability_matches m

                INNER JOIN organization_assets a
                    ON m.asset_id = a.asset_id

                INNER JOIN unified_vulnerability_intelligence u
                    ON m.cve_id = u.cve_id

                WHERE m.match_status = 'candidate_match'
            """)
        ).mappings().all()

    if not records:
        print("No eligible candidate matches found.")
        print("Risk calculations skipped.")
        print("Review required matches before calculating asset risk.")
        return

    saved_count = 0
    skipped_count = 0

    with engine.begin() as connection:

        for row in records:

            result, error = calculate_risk(
                cvss=row["cvss_score"],
                epss=row["epss_score"],
                is_kev=row["is_kev"],
                criticality=row["criticality"],
                exposure=row["exposure"]
            )

            if error:
                skipped_count += 1

                print(f"Skipped: {row['cve_id']}")
                print(f"Reason : {error}")
                print("-" * 45)
                continue

            components = result["components"]

            connection.execute(
                text("""
                    INSERT INTO asset_risk_scores (
                        asset_id,
                        cve_id,
                        cvss_component,
                        epss_component,
                        kev_component,
                        criticality_component,
                        exposure_component,
                        overall_risk_score,
                        risk_level,
                        scoring_method
                    )
                    VALUES (
                        :asset_id,
                        :cve_id,
                        :cvss,
                        :epss,
                        :kev,
                        :criticality,
                        :exposure,
                        :score,
                        :level,
                        'CYBERPULSE_V1'
                    )
                    ON DUPLICATE KEY UPDATE
                        cvss_component = VALUES(cvss_component),
                        epss_component = VALUES(epss_component),
                        kev_component = VALUES(kev_component),
                        criticality_component = VALUES(criticality_component),
                        exposure_component = VALUES(exposure_component),
                        overall_risk_score = VALUES(overall_risk_score),
                        risk_level = VALUES(risk_level),
                        calculated_at = CURRENT_TIMESTAMP
                """),
                {
                    "asset_id": row["asset_id"],
                    "cve_id": row["cve_id"],
                    "cvss": components["cvss"],
                    "epss": components["epss"],
                    "kev": components["kev"],
                    "criticality": components["criticality"],
                    "exposure": components["exposure"],
                    "score": result["score"],
                    "level": result["level"]
                }
            )

            saved_count += 1

            print(f"Asset : {row['asset_name']}")
            print(f"CVE   : {row['cve_id']}")
            print(f"Score : {result['score']}")
            print(f"Level : {result['level']}")
            print("-" * 45)

    print("\n========== RISK ENGINE SUMMARY ==========")
    print(f"Eligible records : {len(records)}")
    print(f"Saved scores     : {saved_count}")
    print(f"Skipped records  : {skipped_count}")
    print("\nRisk engine execution completed.")

def test_risk_calculation():

    print("\n========== RISK FORMULA TEST ==========\n")

    result, error = calculate_risk(
        cvss=9.0,
        epss=0.70,
        is_kev=1,
        criticality="Critical",
        exposure="Internet-Facing"
    )

    if error:
        print("Test failed:", error)
        return

    print("Expected score : 91.50")
    print("Actual score   :", result["score"])
    print("Risk level     :", result["level"])
    print("Components     :", result["components"])

    assert result["score"] == 91.5
    assert result["level"] == "CRITICAL"

    print("\nRisk calculation test passed!")
if __name__ == "__main__":
    test_risk_calculation();