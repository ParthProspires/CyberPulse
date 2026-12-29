"""Phase 1 tests: configuration validation, database schema, and backward compatibility."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from config.settings import ApiSettings, RiskWeightConfig, load_settings
from dashboard.queries import (
    get_asset_matches,
    get_dashboard_metrics,
    get_recent_kev,
    get_severity_distribution,
    get_top_epss,
)
from database.connection import engine


def test_default_risk_weights_sum_to_one():
    cfg = RiskWeightConfig()
    cfg.validate()
    assert round(cfg.cvss + cfg.epss + cfg.kev + cfg.criticality + cfg.exposure, 6) == 1.0


def test_invalid_risk_weights_rejected():
    cfg = RiskWeightConfig(cvss=0.50, epss=0.50, kev=0.50, criticality=0.0, exposure=0.0)
    with pytest.raises(ValueError, match="sum to 1.00"):
        cfg.validate()


def test_invalid_thresholds_rejected():
    cfg = RiskWeightConfig(threshold_critical=50, threshold_high=60, threshold_medium=35)
    with pytest.raises(ValueError, match="Priority thresholds"):
        cfg.validate()


def test_nvd_request_delay_respects_api_key():
    assert ApiSettings(nvd_api_key=None).nvd_request_delay == 6.5
    assert ApiSettings(nvd_api_key="test-key").nvd_request_delay == 0.7


def test_load_settings_succeeds():
    settings = load_settings(require_db=True)
    assert settings.db.name == "cyberpulse"
    assert settings.api.nvd_api_url.startswith("https://")
    assert settings.api.kev_api_url.startswith("https://")
    assert settings.api.epss_csv_url.startswith("https://")


def test_migrated_tables_and_views_exist():
    expected = {
        "schema_migrations",
        "data_sources",
        "sync_logs",
        "cvss_metrics",
        "cve_weaknesses",
        "cve_references",
        "products",
        "affected_products",
        "organizations",
        "assets",
        "asset_vulnerabilities",
        "risk_assessments",
        "remediation_records",
        "risk_weight_configs",
        "unified_vulnerability_intelligence",
        "vw_bi_vulnerabilities",
        "vw_bi_kev_timeline",
        "vw_bi_asset_risk",
        "vw_bi_vendor_stats",
    }
    with engine.connect() as conn:
        found = {
            row[0] for row in conn.execute(text("SHOW FULL TABLES")).fetchall()
        }
    missing = expected - found
    assert not missing, f"Missing tables/views: {sorted(missing)}"


def test_data_sources_and_demo_org_seeded():
    with engine.connect() as conn:
        codes = set(
            conn.execute(text("SELECT source_code FROM data_sources")).scalars().all()
        )
        demo_org = conn.execute(
            text("SELECT is_demo FROM organizations WHERE org_name = 'Demo Organization'")
        ).scalar()
        legacy_assets = conn.execute(text("SELECT COUNT(*) FROM organization_assets")).scalar()
        new_assets = conn.execute(text("SELECT COUNT(*) FROM assets")).scalar()
        legacy_matches = conn.execute(text("SELECT COUNT(*) FROM asset_vulnerability_matches")).scalar()
        new_matches = conn.execute(text("SELECT COUNT(*) FROM asset_vulnerabilities")).scalar()

    assert {"NVD", "CISA_KEV", "FIRST_EPSS"}.issubset(codes)
    assert demo_org == 1
    assert new_assets >= legacy_assets
    assert new_matches >= legacy_matches


def test_dashboard_queries_backward_compatible():
    metrics = get_dashboard_metrics()
    assert metrics["total_vulnerabilities"] >= 6010
    assert metrics["known_exploited"] >= 1870
    assert metrics["organization_assets"] >= 5
    assert "candidate_matches" in metrics
    assert "needs_review" in metrics

    assert list(get_severity_distribution().columns) == ["severity", "total"]
    assert not get_top_epss().empty
    assert not get_recent_kev().empty
    assert not get_asset_matches().empty
