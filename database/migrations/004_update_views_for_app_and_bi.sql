-- Migration 004: Backward-compatible unified view + dedicated Power BI reporting views
-- Non-destructive: keeps all existing column names in unified_vulnerability_intelligence.

CREATE OR REPLACE VIEW unified_vulnerability_intelligence AS
SELECT
    v.cve_id,
    v.description,
    v.published_date,
    v.cvss_score,
    v.severity,
    CASE WHEN k.cve_id IS NOT NULL THEN 1 ELSE 0 END AS is_kev,
    k.vendor_project,
    k.product,
    k.date_added,
    k.due_date,
    k.required_action,
    e.epss_score,
    e.percentile,
    e.score_date AS epss_score_date,
    v.last_modified,
    v.vuln_status,
    v.cvss_version,
    v.cvss_vector,
    k.known_ransomware_campaign_use,
    v.source_url
FROM vulnerabilities v
LEFT JOIN kev_records k
    ON v.cve_id = k.cve_id
LEFT JOIN (
    SELECT e1.cve_id, e1.score_date, e1.epss_score, e1.percentile
    FROM epss_history e1
    INNER JOIN (
        SELECT cve_id, MAX(score_date) AS latest_date
        FROM epss_history
        GROUP BY cve_id
    ) latest
        ON e1.cve_id = latest.cve_id
       AND e1.score_date = latest.latest_date
) e
    ON v.cve_id = e.cve_id;

CREATE OR REPLACE VIEW vw_bi_vulnerabilities AS
SELECT
    cve_id,
    published_date,
    DATE_FORMAT(published_date, '%Y-%m') AS published_month,
    last_modified,
    vuln_status,
    cvss_score,
    cvss_version,
    COALESCE(severity, 'UNSPECIFIED') AS severity,
    is_kev,
    epss_score,
    percentile,
    epss_score_date,
    vendor_project,
    product,
    known_ransomware_campaign_use,
    date_added AS kev_date_added,
    due_date AS kev_due_date,
    source_url
FROM unified_vulnerability_intelligence;

CREATE OR REPLACE VIEW vw_bi_kev_timeline AS
SELECT
    cve_id,
    vendor_project,
    product,
    vulnerability_name,
    date_added,
    DATE_FORMAT(date_added, '%Y-%m') AS added_month,
    due_date,
    known_ransomware_campaign_use,
    required_action
FROM kev_records;

CREATE OR REPLACE VIEW vw_bi_asset_risk AS
SELECT
    o.org_id,
    o.org_name,
    o.is_demo AS org_is_demo,
    a.asset_id,
    a.asset_name,
    a.vendor,
    a.product,
    a.version,
    a.criticality,
    a.exposure,
    a.environment,
    a.is_demo AS asset_is_demo,
    av.match_id,
    av.cve_id,
    av.match_status,
    av.match_confidence,
    av.evidence_count,
    av.match_reason,
    ra.cvss_component,
    ra.epss_component,
    ra.kev_component,
    ra.criticality_component,
    ra.exposure_component,
    ra.overall_risk_score,
    ra.risk_level,
    ra.scoring_method,
    ra.calculated_at,
    COALESCE(rr.status, 'open') AS remediation_status,
    rr.owner AS remediation_owner,
    rr.target_due_date AS remediation_due_date
FROM asset_vulnerabilities av
INNER JOIN assets a ON av.asset_id = a.asset_id
INNER JOIN organizations o ON a.org_id = o.org_id
LEFT JOIN risk_assessments ra ON av.match_id = ra.match_id
LEFT JOIN remediation_records rr ON av.match_id = rr.match_id;

CREATE OR REPLACE VIEW vw_bi_vendor_stats AS
SELECT
    p.vendor_display AS vendor,
    p.vendor_norm,
    COUNT(DISTINCT ap.cve_id) AS total_cves,
    SUM(CASE WHEN v.severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_cves,
    SUM(CASE WHEN v.severity = 'HIGH' THEN 1 ELSE 0 END) AS high_cves,
    SUM(CASE WHEN k.cve_id IS NOT NULL THEN 1 ELSE 0 END) AS kev_cves
FROM affected_products ap
INNER JOIN products p ON ap.product_id = p.product_id
INNER JOIN vulnerabilities v ON ap.cve_id = v.cve_id
LEFT JOIN kev_records k ON ap.cve_id = k.cve_id
WHERE ap.vulnerable = 1
GROUP BY p.vendor_display, p.vendor_norm;
