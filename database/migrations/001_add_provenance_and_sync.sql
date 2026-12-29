-- Migration 001: Provenance, synchronization audit logs, CVSS metrics, CWE weaknesses, and references
-- Non-destructive: creates only new tables and seeds data_sources metadata rows.

CREATE TABLE IF NOT EXISTS data_sources (
    source_id INT NOT NULL AUTO_INCREMENT,
    source_code VARCHAR(40) NOT NULL,
    name VARCHAR(120) NOT NULL,
    base_url TEXT NOT NULL,
    refresh_interval_hours INT NOT NULL DEFAULT 24,
    last_successful_sync DATETIME DEFAULT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (source_id),
    UNIQUE KEY uq_source_code (source_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT IGNORE INTO data_sources (source_code, name, base_url, refresh_interval_hours, is_active) VALUES
    ('NVD', 'NIST National Vulnerability Database (API 2.0)', 'https://services.nvd.nist.gov/rest/json/cves/2.0', 6, 1),
    ('CISA_KEV', 'CISA Known Exploited Vulnerabilities Catalog', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 2, 1),
    ('FIRST_EPSS', 'FIRST Exploit Prediction Scoring System', 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz', 24, 1);

CREATE TABLE IF NOT EXISTS sync_logs (
    log_id BIGINT NOT NULL AUTO_INCREMENT,
    source_id INT NOT NULL,
    sync_mode VARCHAR(40) NOT NULL DEFAULT 'incremental',
    started_at DATETIME NOT NULL,
    finished_at DATETIME DEFAULT NULL,
    status VARCHAR(30) NOT NULL,
    records_fetched INT NOT NULL DEFAULT 0,
    records_inserted INT NOT NULL DEFAULT 0,
    records_updated INT NOT NULL DEFAULT 0,
    records_skipped INT NOT NULL DEFAULT 0,
    error_message TEXT DEFAULT NULL,
    metadata JSON DEFAULT NULL,
    PRIMARY KEY (log_id),
    KEY idx_sync_source_started (source_id, started_at),
    KEY idx_sync_status (status),
    CONSTRAINT fk_sync_source FOREIGN KEY (source_id) REFERENCES data_sources (source_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS cvss_metrics (
    metric_id BIGINT NOT NULL AUTO_INCREMENT,
    cve_id VARCHAR(30) NOT NULL,
    cvss_version VARCHAR(10) NOT NULL,
    source_name VARCHAR(100) NOT NULL DEFAULT 'NVD',
    metric_type VARCHAR(30) NOT NULL DEFAULT 'Primary',
    base_score DECIMAL(3,1) DEFAULT NULL,
    base_severity VARCHAR(20) DEFAULT NULL,
    vector_string VARCHAR(150) DEFAULT NULL,
    exploitability_score DECIMAL(3,1) DEFAULT NULL,
    impact_score DECIMAL(3,1) DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (metric_id),
    UNIQUE KEY uq_cvss_metric (cve_id, cvss_version, source_name, metric_type),
    KEY idx_cvss_score (base_score),
    KEY idx_cvss_severity (base_severity),
    CONSTRAINT fk_cvss_cve FOREIGN KEY (cve_id) REFERENCES vulnerabilities (cve_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS cve_weaknesses (
    id BIGINT NOT NULL AUTO_INCREMENT,
    cve_id VARCHAR(30) NOT NULL,
    cwe_id VARCHAR(40) NOT NULL,
    source_name VARCHAR(100) NOT NULL DEFAULT 'NVD',
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_cve_cwe (cve_id, cwe_id, source_name),
    KEY idx_weakness_cwe (cwe_id),
    CONSTRAINT fk_weakness_cve FOREIGN KEY (cve_id) REFERENCES vulnerabilities (cve_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS cve_references (
    id BIGINT NOT NULL AUTO_INCREMENT,
    cve_id VARCHAR(30) NOT NULL,
    url VARCHAR(700) NOT NULL,
    url_hash CHAR(64) NOT NULL,
    source_name VARCHAR(100) DEFAULT NULL,
    tags VARCHAR(255) DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_cve_ref_hash (cve_id, url_hash),
    CONSTRAINT fk_ref_cve FOREIGN KEY (cve_id) REFERENCES vulnerabilities (cve_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
