-- Migration 003: Organizations, assets, asset_vulnerabilities, risk_assessments, remediation_records, and risk_weight_configs
-- Non-destructive: keeps legacy organization_assets, asset_vulnerability_matches, and asset_risk_scores tables intact.

CREATE TABLE IF NOT EXISTS organizations (
    org_id INT NOT NULL AUTO_INCREMENT,
    org_name VARCHAR(200) NOT NULL,
    industry VARCHAR(120) DEFAULT NULL,
    description TEXT DEFAULT NULL,
    is_demo TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (org_id),
    UNIQUE KEY uq_org_name (org_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT IGNORE INTO organizations (org_name, industry, description, is_demo) VALUES
    ('Demo Organization', 'Academic Sample', 'Explicitly labelled demo organization wrapping initial sample assets. Replace with real organization inventory before operational use.', 1);

CREATE TABLE IF NOT EXISTS assets (
    asset_id INT NOT NULL AUTO_INCREMENT,
    org_id INT NOT NULL,
    legacy_asset_id INT DEFAULT NULL,
    asset_name VARCHAR(255) NOT NULL,
    vendor VARCHAR(255) DEFAULT NULL,
    product VARCHAR(255) NOT NULL,
    version VARCHAR(100) DEFAULT NULL,
    asset_type VARCHAR(100) DEFAULT NULL,
    os_platform VARCHAR(100) DEFAULT NULL,
    criticality VARCHAR(50) NOT NULL,
    exposure VARCHAR(50) DEFAULT NULL,
    environment VARCHAR(100) DEFAULT NULL,
    is_demo TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (asset_id),
    UNIQUE KEY uq_legacy_asset (legacy_asset_id),
    KEY idx_assets_org (org_id),
    KEY idx_assets_vendor_product (vendor, product),
    CONSTRAINT fk_assets_org FOREIGN KEY (org_id) REFERENCES organizations (org_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Copy existing demo assets once without modifying organization_assets
INSERT IGNORE INTO assets (
    org_id,
    legacy_asset_id,
    asset_name,
    vendor,
    product,
    version,
    asset_type,
    criticality,
    exposure,
    environment,
    is_demo,
    created_at
)
SELECT
    o.org_id,
    oa.asset_id,
    oa.asset_name,
    oa.vendor,
    oa.product,
    oa.version,
    oa.asset_type,
    oa.criticality,
    oa.exposure,
    oa.environment,
    1,
    oa.created_at
FROM organization_assets oa
CROSS JOIN (SELECT org_id FROM organizations WHERE org_name = 'Demo Organization' LIMIT 1) o;

CREATE TABLE IF NOT EXISTS asset_vulnerabilities (
    match_id BIGINT NOT NULL AUTO_INCREMENT,
    asset_id INT NOT NULL,
    cve_id VARCHAR(30) NOT NULL,
    match_status VARCHAR(30) NOT NULL,
    match_confidence DECIMAL(5,2) DEFAULT NULL,
    evidence_count INT NOT NULL DEFAULT 0,
    match_reason TEXT DEFAULT NULL,
    evidence_details JSON DEFAULT NULL,
    manual_override TINYINT(1) NOT NULL DEFAULT 0,
    reviewer_note TEXT DEFAULT NULL,
    matcher_version VARCHAR(20) NOT NULL DEFAULT '2.0',
    evaluated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (match_id),
    UNIQUE KEY uq_asset_vuln (asset_id, cve_id),
    KEY idx_av_status (match_status),
    KEY idx_av_cve (cve_id),
    CONSTRAINT fk_av_asset FOREIGN KEY (asset_id) REFERENCES assets (asset_id) ON DELETE CASCADE,
    CONSTRAINT fk_av_cve FOREIGN KEY (cve_id) REFERENCES vulnerabilities (cve_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Migrate existing match evaluations into asset_vulnerabilities as 'possible' (manual review required)
INSERT IGNORE INTO asset_vulnerabilities (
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
INNER JOIN assets a ON a.legacy_asset_id = m.asset_id;

CREATE TABLE IF NOT EXISTS risk_assessments (
    assessment_id BIGINT NOT NULL AUTO_INCREMENT,
    match_id BIGINT NOT NULL,
    cvss_component DECIMAL(5,2) DEFAULT NULL,
    epss_component DECIMAL(5,2) DEFAULT NULL,
    kev_component DECIMAL(5,2) DEFAULT NULL,
    criticality_component DECIMAL(5,2) DEFAULT NULL,
    exposure_component DECIMAL(5,2) DEFAULT NULL,
    overall_risk_score DECIMAL(5,2) DEFAULT NULL,
    risk_level VARCHAR(25) DEFAULT NULL,
    weights_used JSON DEFAULT NULL,
    score_explanation TEXT DEFAULT NULL,
    scoring_method VARCHAR(30) NOT NULL DEFAULT 'CYBERPULSE_V2',
    calculated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (assessment_id),
    UNIQUE KEY uq_match_scoring_method (match_id, scoring_method),
    KEY idx_ra_score (overall_risk_score),
    KEY idx_ra_level (risk_level),
    CONSTRAINT fk_ra_match FOREIGN KEY (match_id) REFERENCES asset_vulnerabilities (match_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS remediation_records (
    remediation_id BIGINT NOT NULL AUTO_INCREMENT,
    match_id BIGINT NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'open',
    owner VARCHAR(120) DEFAULT NULL,
    target_due_date DATE DEFAULT NULL,
    action_plan TEXT DEFAULT NULL,
    resolution_notes TEXT DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (remediation_id),
    UNIQUE KEY uq_remediation_match (match_id),
    KEY idx_rem_status (status),
    KEY idx_rem_due (target_due_date),
    CONSTRAINT fk_rem_match FOREIGN KEY (match_id) REFERENCES asset_vulnerabilities (match_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS risk_weight_configs (
    config_id INT NOT NULL AUTO_INCREMENT,
    org_id INT NOT NULL,
    w_cvss DECIMAL(4,2) NOT NULL DEFAULT 0.25,
    w_epss DECIMAL(4,2) NOT NULL DEFAULT 0.20,
    w_kev DECIMAL(4,2) NOT NULL DEFAULT 0.25,
    w_criticality DECIMAL(4,2) NOT NULL DEFAULT 0.20,
    w_exposure DECIMAL(4,2) NOT NULL DEFAULT 0.10,
    threshold_critical INT NOT NULL DEFAULT 80,
    threshold_high INT NOT NULL DEFAULT 60,
    threshold_medium INT NOT NULL DEFAULT 35,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (config_id),
    UNIQUE KEY uq_org_weight_config (org_id),
    CONSTRAINT fk_rwc_org FOREIGN KEY (org_id) REFERENCES organizations (org_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT IGNORE INTO risk_weight_configs (org_id, w_cvss, w_epss, w_kev, w_criticality, w_exposure, threshold_critical, threshold_high, threshold_medium, is_active)
SELECT org_id, 0.25, 0.20, 0.25, 0.20, 0.10, 80, 60, 35, 1
FROM organizations
WHERE org_name = 'Demo Organization';
