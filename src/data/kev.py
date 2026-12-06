"""Download and load CISA's Known Exploited Vulnerabilities (KEV) catalog."""

import json
import logging
from pathlib import Path
from typing import Sequence

import pandas as pd
import requests

logger = logging.getLogger(__name__)

COLUMNS = {
    "cveID": "cve_id",
    "dateAdded": "date_added",
    "vendorProject": "vendor",
    "knownRansomwareCampaignUse": "ransomware",
}


def download_kev(output_file: Path, urls: Sequence[str], timeout: int = 30) -> bool:
    """Save the KEV catalog from the first URL that serves a usable copy.

    KEV is an extra section on a report about NVD, so this never raises. When
    every URL fails, an older local copy is removed: a stale catalog would
    publish an undercount that looks like a quiet month, while a missing one
    only drops the section.

    Args:
        output_file: Path to save the catalog
        urls: Sources to try, in order
        timeout: Request timeout in seconds

    Returns:
        True if a fresh catalog was saved
    """
    output_file = Path(output_file)
    for url in urls:
        try:
            response = requests.get(url, timeout=timeout)
            response.raise_for_status()
            catalog = response.json()
            _entries(catalog)
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text(json.dumps(catalog))
            logger.info("KEV catalog saved from %s", url)
            return True
        except (requests.RequestException, OSError, ValueError) as e:
            logger.warning("Could not get the KEV catalog from %s: %s", url, e)

    try:
        output_file.unlink(missing_ok=True)
    except OSError as e:
        logger.warning("Could not remove the old KEV catalog: %s", e)
    return False


def load_kev(data_file: Path) -> tuple[pd.DataFrame, str]:
    """Load a saved catalog.

    Args:
        data_file: Path to the saved catalog

    Returns:
        The entries and the catalog version, or an empty frame and "" if the
        catalog is missing or unreadable
    """
    data_file = Path(data_file)
    if not data_file.exists():
        logger.warning("No KEV catalog at %s; run 'download-data' first", data_file)
        return pd.DataFrame(), ""

    try:
        catalog = json.loads(data_file.read_text())
        df = pd.DataFrame(_entries(catalog))[list(COLUMNS)].rename(columns=COLUMNS)
        df["date_added"] = pd.to_datetime(df["date_added"])
        return df, str(catalog.get("catalogVersion", "unknown"))
    except (OSError, ValueError, KeyError) as e:
        logger.warning("Could not read the KEV catalog at %s: %s", data_file, e)
        return pd.DataFrame(), ""


def _entries(catalog) -> list:
    """Return the catalog's entries, or raise ValueError if it has none."""
    entries = catalog.get("vulnerabilities") if isinstance(catalog, dict) else None
    if not isinstance(entries, list) or not entries:
        raise ValueError("not a KEV catalog, or an empty one")
    return entries
