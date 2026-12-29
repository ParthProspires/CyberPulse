"""
Numbered, idempotent SQL migration runner for CYBERPULSE.

Usage:
    python -m database.migrations.runner
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import text

from config.logging_config import get_logger
from database.connection import engine

logger = get_logger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent

# Optional additive columns on legacy tables (checked via information_schema
# because MySQL 8.x does not support ALTER TABLE ... ADD COLUMN IF NOT EXISTS).
ADDITIVE_COLUMNS: list[tuple[str, str, str]] = [
    ("vulnerabilities", "vuln_status", "VARCHAR(40) DEFAULT NULL"),
    ("vulnerabilities", "cvss_version", "VARCHAR(10) DEFAULT NULL"),
    ("vulnerabilities", "cvss_vector", "VARCHAR(150) DEFAULT NULL"),
    ("vulnerabilities", "updated_at", "TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP"),
    ("kev_records", "vulnerability_name", "VARCHAR(255) DEFAULT NULL"),
    ("kev_records", "notes", "TEXT DEFAULT NULL"),
]


def _ensure_migrations_table() -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(120) NOT NULL,
                    applied_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (version)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
                """
            )
        )


def _column_exists(conn, table_name: str, column_name: str) -> bool:
    result = conn.execute(
        text(
            """
            SELECT COUNT(*)
            FROM information_schema.columns
            WHERE table_schema = DATABASE()
              AND table_name = :table_name
              AND column_name = :column_name
            """
        ),
        {"table_name": table_name, "column_name": column_name},
    ).scalar()
    return bool(result)


def _index_exists(conn, table_name: str, index_name: str) -> bool:
    result = conn.execute(
        text(
            """
            SELECT COUNT(*)
            FROM information_schema.statistics
            WHERE table_schema = DATABASE()
              AND table_name = :table_name
              AND index_name = :index_name
            """
        ),
        {"table_name": table_name, "index_name": index_name},
    ).scalar()
    return bool(result)


def ensure_legacy_enhancements() -> list[str]:
    """Safely add non-breaking columns and indexes to existing tables."""
    applied: list[str] = []
    with engine.begin() as conn:
        for table_name, column_name, definition in ADDITIVE_COLUMNS:
            if not _column_exists(conn, table_name, column_name):
                conn.execute(
                    text(f"ALTER TABLE `{table_name}` ADD COLUMN `{column_name}` {definition}")
                )
                msg = f"Added column {table_name}.{column_name}"
                logger.info(msg)
                applied.append(msg)

        indexes = [
            ("vulnerabilities", "idx_vuln_published", "`published_date`"),
            ("vulnerabilities", "idx_vuln_modified", "`last_modified`"),
            ("vulnerabilities", "idx_vuln_severity", "`severity`"),
            ("kev_records", "idx_kev_date_added", "`date_added`"),
            ("epss_history", "idx_epss_score_date", "`score_date`"),
        ]
        for table_name, index_name, cols in indexes:
            if not _index_exists(conn, table_name, index_name):
                conn.execute(
                    text(f"CREATE INDEX `{index_name}` ON `{table_name}` ({cols})")
                )
                msg = f"Created index {table_name}.{index_name}"
                logger.info(msg)
                applied.append(msg)

    return applied


def _split_sql_statements(sql_text: str) -> list[str]:
    """Split a migration SQL file into executable statements, ignoring comments."""
    cleaned_lines = [
        line for line in sql_text.splitlines() if not line.strip().startswith("--")
    ]
    joined = "\n".join(cleaned_lines)
    return [stmt.strip() for stmt in joined.split(";") if stmt.strip()]


def run_migrations() -> list[str]:
    """Apply all pending SQL migration files in alphabetical order."""
    _ensure_migrations_table()
    ensure_legacy_enhancements()

    with engine.connect() as conn:
        already_applied = set(
            conn.execute(text("SELECT version FROM schema_migrations")).scalars().all()
        )

    sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    newly_applied: list[str] = []

    for sql_file in sql_files:
        version = sql_file.name
        if version in already_applied:
            logger.info("Skipping already-applied migration: %s", version)
            continue

        logger.info("Applying migration: %s", version)
        sql_text = sql_file.read_text(encoding="utf-8")
        statements = _split_sql_statements(sql_text)

        with engine.begin() as conn:
            for statement in statements:
                conn.execute(text(statement))
            conn.execute(
                text("INSERT INTO schema_migrations (version) VALUES (:version)"),
                {"version": version},
            )

        newly_applied.append(version)
        logger.info("Applied migration successfully: %s", version)

    return newly_applied


if __name__ == "__main__":
    applied = run_migrations()
    if applied:
        print("Applied migrations:", ", ".join(applied))
    else:
        print("Database schema is already up to date.")
