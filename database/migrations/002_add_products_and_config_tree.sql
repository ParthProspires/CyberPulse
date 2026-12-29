-- Migration 002: Normalized products and CPE configuration tree table (preserving AND/OR/negate)
-- Non-destructive: keeps legacy vulnerability_cpe_matches table intact.

CREATE TABLE IF NOT EXISTS products (
    product_id BIGINT NOT NULL AUTO_INCREMENT,
    part CHAR(1) NOT NULL DEFAULT 'a',
    vendor_norm VARCHAR(150) NOT NULL,
    product_norm VARCHAR(150) NOT NULL,
    vendor_display VARCHAR(200) DEFAULT NULL,
    product_display VARCHAR(200) DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (product_id),
    UNIQUE KEY uq_product_key (part, vendor_norm, product_norm),
    KEY idx_product_vendor (vendor_norm),
    KEY idx_product_name (product_norm)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS affected_products (
    affected_id BIGINT NOT NULL AUTO_INCREMENT,
    cve_id VARCHAR(30) NOT NULL,
    product_id BIGINT NOT NULL,
    config_index INT NOT NULL DEFAULT 0,
    node_path VARCHAR(100) NOT NULL DEFAULT '0',
    node_operator VARCHAR(10) NOT NULL DEFAULT 'OR',
    negate_flag TINYINT(1) NOT NULL DEFAULT 0,
    match_criteria_id VARCHAR(100) DEFAULT NULL,
    cpe_criteria TEXT NOT NULL,
    vulnerable TINYINT(1) NOT NULL DEFAULT 1,
    cpe_version VARCHAR(100) DEFAULT NULL,
    target_sw VARCHAR(100) DEFAULT NULL,
    target_hw VARCHAR(100) DEFAULT NULL,
    version_start_including VARCHAR(100) DEFAULT NULL,
    version_start_excluding VARCHAR(100) DEFAULT NULL,
    version_end_including VARCHAR(100) DEFAULT NULL,
    version_end_excluding VARCHAR(100) DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (affected_id),
    KEY idx_aff_cve (cve_id),
    KEY idx_aff_product (product_id),
    KEY idx_aff_cve_config (cve_id, config_index, node_path),
    KEY idx_aff_match_id (match_criteria_id),
    CONSTRAINT fk_aff_cve FOREIGN KEY (cve_id) REFERENCES vulnerabilities (cve_id) ON DELETE CASCADE,
    CONSTRAINT fk_aff_product FOREIGN KEY (product_id) REFERENCES products (product_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
