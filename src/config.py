"""Configuration management for CVE statistics."""

import os
from pathlib import Path
from datetime import datetime
from typing import Optional


class Config:
    """Central configuration for the application."""

    # Paths
    PROJECT_ROOT = Path(__file__).parent.parent
    DATA_DIR = PROJECT_ROOT / "data"
    OUTPUT_DIR = PROJECT_ROOT / "outputs"
    CACHE_DIR = DATA_DIR / "cache"

    # NVD Data
    NVD_DATA_FILE = DATA_DIR / "nvd.jsonl"
    NVD_SOURCE_URL = os.getenv(
        "NVD_SOURCE_URL", "https://nvd.handsonhacking.org/nvd.jsonl"
    )
    # CISA Known Exploited Vulnerabilities. The second URL is CISA's own mirror,
    # for when cisa.gov turns away a CI runner.
    KEV_DATA_FILE = DATA_DIR / "kev.json"
    KEV_SOURCE_URLS = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
        "known_exploited_vulnerabilities.json",
    )
    DOWNLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MB chunks

    # Analysis
    ANALYSIS_YEAR: Optional[int] = None
    ANALYSIS_MONTH: Optional[int] = None

    # Output formats
    REPORT_FORMATS = ["markdown", "json"]
    IMAGE_FORMATS = ["png"]

    # Logging
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    # GitHub Actions
    IS_CI = os.getenv("CI") == "true"
    GITHUB_ACTIONS = os.getenv("GITHUB_ACTIONS") == "true"

    # Data processing
    ENABLE_CACHE = True
    CACHE_EXPIRY_DAYS = 1  # Refresh cache daily

    @classmethod
    def report_now(cls, now: datetime) -> datetime:
        """The date to report as of: ``now``, unless REPORT_MONTH overrides it.

        Everything that picks a period treats the 1st as "report on the month
        that just ended". GitHub can start a scheduled run a day late, and then
        that rule picks the wrong month, so the workflow names the month in
        REPORT_MONTH (YYYY-MM) and the run behaves as if it were the 1st of the
        following one.

        Args:
            now: The actual current time

        Returns:
            The time to select the reporting period by

        Raises:
            ValueError: If REPORT_MONTH is malformed or has not finished
        """
        report_month = os.getenv("REPORT_MONTH")
        if not report_month:
            return now
        month = datetime.strptime(report_month, "%Y-%m")
        as_of = datetime(month.year + month.month // 12, month.month % 12 + 1, 1)
        if as_of > now:
            raise ValueError(f"REPORT_MONTH {report_month} has not finished")
        return as_of

    @classmethod
    def get_current_month_info(cls) -> tuple[int, int]:
        """Get the year and month to analyze.

        The workflow runs on the 1st of each month to report on the
        previous month.  On the 1st we therefore return (prev_year,
        prev_month); on any other day we return the current month
        (useful for manual / mid-month runs).  REPORT_MONTH overrides
        both; see report_now.

        Returns:
            Tuple of (year, month)
        """
        now = cls.report_now(datetime.now())
        if now.day == 1:
            # Roll back to previous month
            if now.month == 1:
                return (now.year - 1, 12)
            return (now.year, now.month - 1)
        return (now.year, now.month)

    @classmethod
    def get_report_output_dir(cls, year: int, month: Optional[int] = None) -> Path:
        """Get output directory for reports.

        Args:
            year: Year for report
            month: Month for report (optional)

        Returns:
            Path to output directory
        """
        if month:
            month_name = datetime(year, month, 1).strftime("%B")
            output_path = cls.OUTPUT_DIR / str(year) / month_name
        else:
            output_path = cls.OUTPUT_DIR / str(year)

        output_path.mkdir(parents=True, exist_ok=True)
        return output_path

    @classmethod
    def ensure_directories(cls) -> None:
        """Ensure all required directories exist."""
        for directory in [cls.DATA_DIR, cls.OUTPUT_DIR, cls.CACHE_DIR]:
            directory.mkdir(parents=True, exist_ok=True)

    @classmethod
    def to_dict(cls) -> dict:
        """Convert config to dictionary for logging/debugging."""
        return {
            "project_root": str(cls.PROJECT_ROOT),
            "data_dir": str(cls.DATA_DIR),
            "output_dir": str(cls.OUTPUT_DIR),
            "nvd_data_file": str(cls.NVD_DATA_FILE),
            "is_ci": cls.IS_CI,
            "github_actions": cls.GITHUB_ACTIONS,
        }
