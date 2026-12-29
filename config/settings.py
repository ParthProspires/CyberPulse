"""
Centralized settings loaded from environment variables (.env).

All defaults are safe for local development and never hardcode secrets.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
LOGS_DIR = DATA_DIR / "logs"
EXPORTS_DIR = DATA_DIR / "exports"

load_dotenv(PROJECT_ROOT / ".env")


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _get_optional(name: str) -> str | None:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return None
    return raw.strip()


@dataclass(frozen=True)
class DatabaseSettings:
    user: str
    password: str
    host: str = "localhost"
    port: int = 3306
    name: str = "cyberpulse"


@dataclass(frozen=True)
class ApiSettings:
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    kev_api_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    epss_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    nvd_refresh_hours: int = 6
    kev_refresh_hours: int = 2
    epss_refresh_hours: int = 24
    http_timeout_seconds: int = 60
    max_retries: int = 3

    @property
    def nvd_request_delay(self) -> float:
        """Respect NIST NVD rate limits: 50/30s with key, 5/30s without."""
        return 0.7 if self.nvd_api_key else 6.5


@dataclass(frozen=True)
class RiskWeightConfig:
    """
    Proposed CYBERPULSE_V2 prioritization weights (heuristic, not an industry standard).

    Formula: R = w_cvss*C + w_epss*E + w_kev*K + w_criticality*A + w_exposure*X
    where X represents exposure matching confidence (confirmed=100, possible=50).
    """

    cvss: float = 0.25
    epss: float = 0.20
    kev: float = 0.25
    criticality: float = 0.20
    exposure: float = 0.10
    threshold_critical: int = 80
    threshold_high: int = 60
    threshold_medium: int = 35

    def validate(self) -> None:
        total = round(
            self.cvss + self.epss + self.kev + self.criticality + self.exposure,
            6,
        )
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Risk weights must sum to 1.00 (got {total}).")
        for name in ("cvss", "epss", "kev", "criticality", "exposure"):
            val = getattr(self, name)
            if val < 0 or val > 1:
                raise ValueError(f"Weight '{name}' must be between 0 and 1 (got {val}).")
        if not (0 <= self.threshold_medium < self.threshold_high < self.threshold_critical <= 100):
            raise ValueError("Priority thresholds must satisfy 0 <= medium < high < critical <= 100.")


@dataclass(frozen=True)
class AppSettings:
    db: DatabaseSettings
    api: ApiSettings = field(default_factory=ApiSettings)
    risk: RiskWeightConfig = field(default_factory=RiskWeightConfig)
    log_level: str = "INFO"


def load_settings(require_db: bool = True) -> AppSettings:
    """Load and validate application settings from environment variables."""
    db_user = os.getenv("DB_USER", "")
    db_password = os.getenv("DB_PASSWORD")

    if require_db and (not db_user or db_password is None):
        raise ValueError("Please configure DB_USER and DB_PASSWORD in .env")

    db = DatabaseSettings(
        user=db_user,
        password=db_password or "",
        host=os.getenv("DB_HOST", "localhost"),
        port=_get_int("DB_PORT", 3306),
        name=os.getenv("DB_NAME", "cyberpulse"),
    )

    api = ApiSettings(
        nvd_api_url=os.getenv(
            "NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"
        ).strip(),
        nvd_api_key=_get_optional("NVD_API_KEY"),
        kev_api_url=os.getenv(
            "KEV_API_URL",
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json",
        ).strip(),
        epss_csv_url=os.getenv(
            "EPSS_CSV_URL",
            "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        ).strip(),
        epss_api_url=os.getenv(
            "EPSS_API_URL", "https://api.first.org/data/v1/epss"
        ).strip(),
        nvd_refresh_hours=_get_int("NVD_REFRESH_HOURS", 6),
        kev_refresh_hours=_get_int("KEV_REFRESH_HOURS", 2),
        epss_refresh_hours=_get_int("EPSS_REFRESH_HOURS", 24),
    )

    risk = RiskWeightConfig()
    risk.validate()

    return AppSettings(
        db=db,
        api=api,
        risk=risk,
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
    )
