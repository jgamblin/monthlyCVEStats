"""Tests for the CISA KEV catalog: download, load, and analysis."""

import json
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest
import requests

from src.analysis.kev import KEVAnalyzer
from src.data.kev import download_kev, load_kev

CATALOG = {
    "catalogVersion": "2026.06.30",
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-0001",
            "dateAdded": "2026-06-15",
            "vendorProject": "Acme",
            "knownRansomwareCampaignUse": "Known",
        }
    ],
}


def response(body, status=200):
    fake = MagicMock()
    fake.json.return_value = body
    if status >= 400:
        fake.raise_for_status.side_effect = requests.HTTPError(f"HTTP {status}")
    return fake


def catalog(*rows):
    df = pd.DataFrame(rows, columns=["cve_id", "date_added", "vendor", "ransomware"])
    df["date_added"] = pd.to_datetime(df["date_added"])
    return df


@pytest.fixture
def kev():
    return catalog(
        ("CVE-2024-0001", "2025-02-10", "Acme", "Unknown"),
        ("CVE-2025-0002", "2025-06-20", "Acme", "Unknown"),
        ("CVE-2025-0003", "2025-07-01", "Acme", "Unknown"),
        ("CVE-2026-0001", "2026-01-31", "Bolt", "Unknown"),
        ("CVE-2026-0002", "2026-05-31", "Bolt", "Unknown"),
        ("CVE-2026-0003", "2026-06-01", "Zed", "Known"),
        ("CVE-2019-0004", "2026-06-15", "Acme", "Unknown"),
        ("CVE-2026-0005", "2026-06-30", "Zed", "Unknown"),
        ("CVE-2026-0006", "2026-07-01", "Acme", "Known"),
    )


PUBLISHED = pd.DataFrame(
    {"cve_id": ["CVE-2026-0003", "CVE-2026-0006", "CVE-2026-9999"]}
)
LATER = pd.Timestamp("2026-12-06")


def test_download_falls_back_to_the_mirror(tmp_path):
    out = tmp_path / "kev.json"
    with patch("src.data.kev.requests.get") as get:
        get.side_effect = [response({}, status=403), response(CATALOG)]
        assert download_kev(out, ["https://a.invalid", "https://b.invalid"]) is True
    assert json.loads(out.read_text()) == CATALOG


@pytest.mark.parametrize("body", [{}, [], {"vulnerabilities": []}])
def test_download_failure_removes_a_stale_copy(tmp_path, body):
    out = tmp_path / "kev.json"
    out.write_text(json.dumps(CATALOG))
    with patch("src.data.kev.requests.get", return_value=response(body)):
        assert download_kev(out, ["https://a.invalid"]) is False
    assert not out.exists()


def test_load(tmp_path):
    out = tmp_path / "kev.json"
    out.write_text(json.dumps(CATALOG))
    df, version = load_kev(out)
    assert version == "2026.06.30"
    assert df["date_added"].tolist() == [pd.Timestamp("2026-06-15")]


@pytest.mark.parametrize("text", [None, "not json", "{}", '{"vulnerabilities": [{}]}'])
def test_load_tolerates_a_missing_or_broken_file(tmp_path, text):
    out = tmp_path / "kev.json"
    if text is not None:
        out.write_text(text)
    df, _ = load_kev(out)
    assert df.empty


def test_completed_month(kev):
    """Includes both ends of the month and nothing added after it."""
    result = KEVAnalyzer().analyze(kev, PUBLISHED, 2026, 6, today=LATER)
    assert result == {
        "kev_additions": 3,
        "kev_ransomware": 1,
        "kev_older_ids": 1,
        # CVE-2026-0006 was published but only reached KEV in July.
        "kev_published": 1,
        "kev_prior_month": 1,
        "kev_ytd": 5,
        "kev_prior_ytd": 2,
        "kev_total": 8,
        "kev_top_vendors": {"Zed": 2, "Acme": 1},
        "kev_monthly_counts": {
            "2026-01": 1,
            "2026-02": 0,
            "2026-03": 0,
            "2026-04": 0,
            "2026-05": 1,
            "2026-06": 3,
        },
    }


def test_month_in_progress_compares_like_with_like(kev):
    result = KEVAnalyzer().analyze(
        kev, PUBLISHED, 2026, 6, today=pd.Timestamp("2026-06-15 09:00")
    )
    assert result["kev_additions"] == 2
    assert result["kev_prior_ytd"] == 1  # through June 15, 2025
    assert "kev_prior_month" not in result


def test_january_looks_back_to_december():
    kev = catalog(
        ("CVE-2025-0001", "2025-12-31", "Acme", "Unknown"),
        ("CVE-2026-0001", "2026-01-02", "Acme", "Unknown"),
    )
    result = KEVAnalyzer().analyze(kev, PUBLISHED, 2026, 1, today=LATER)
    assert result["kev_additions"] == 1
    assert result["kev_prior_month"] == 1


def test_a_month_with_no_additions_still_reports(kev):
    """Zero is a finding. Only a missing catalog drops the section."""
    result = KEVAnalyzer().analyze(kev, PUBLISHED, 2026, 3, today=LATER)
    assert result["kev_additions"] == 0
    assert result["kev_top_vendors"] == {}


def test_whole_year(kev):
    result = KEVAnalyzer().analyze(kev, PUBLISHED, 2025, today=LATER)
    assert result["kev_additions"] == 3
    assert len(result["kev_monthly_counts"]) == 12
    assert "kev_prior_month" not in result


def test_nothing_to_report(kev):
    analyzer = KEVAnalyzer()
    assert analyzer.analyze(pd.DataFrame(), PUBLISHED, 2026, 6) == {}
    # Before the catalog existed.
    assert analyzer.analyze(kev, PUBLISHED, 2020, 6, today=LATER) == {}
