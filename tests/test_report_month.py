"""A scheduled run must report on the completed month however late it starts.

GitHub started the 2026-12-01 run at 07:34 UTC on the 2nd. Every module took "not
the 1st" to mean a mid-month run, so November was never published and two days of
December went out in its place.
"""

import json
from datetime import datetime as real_datetime

import pytest

from src.analysis.ytd_growth import YTDAnalyzer
from src.config import Config
from src.reports.ytd_visualizer import YTDVisualizer


@pytest.fixture
def freeze(monkeypatch):
    """freeze(now, report_month) sets the clock and REPORT_MONTH everywhere."""

    def apply(now, report_month=None):
        class FakeDatetime(real_datetime):
            @classmethod
            def now(cls, tz=None):
                return now

        for module in (
            "src.config",
            "src.analysis.ytd_growth",
            "src.reports.ytd_visualizer",
        ):
            monkeypatch.setattr(f"{module}.datetime", FakeDatetime)
        if report_month is None:
            monkeypatch.delenv("REPORT_MONTH", raising=False)
        else:
            monkeypatch.setenv("REPORT_MONTH", report_month)

    return apply


@pytest.fixture
def feed(tmp_path):
    """Two CVEs on the 1st and 28th of every month, 2025 through January 2027."""
    months = [(y, m) for y in (2025, 2026) for m in range(1, 13)] + [(2027, 1)]
    records = [
        {
            "cve": {
                "id": f"CVE-{y}-{m:02d}{d:02d}{i}",
                "published": f"{y}-{m:02d}-{d:02d}T01:00:00.000Z",
                "vulnStatus": "Analyzed",
            }
        }
        for y, m in months
        for d in (1, 28)
        for i in range(2)
    ]
    path = tmp_path / "nvd.jsonl"
    path.write_text(json.dumps(records))
    return path


@pytest.mark.parametrize(
    "now, report_month, expected",
    [
        (real_datetime(2026, 12, 1, 10), None, (2026, 11)),  # on time
        (real_datetime(2026, 12, 1, 10), "2026-11", (2026, 11)),
        (real_datetime(2026, 12, 2, 7, 34), "2026-11", (2026, 11)),  # late
        (real_datetime(2027, 1, 2, 7), "2026-12", (2026, 12)),  # late, new year
        (real_datetime(2026, 12, 6), None, (2026, 12)),  # manual, mid-month
        (real_datetime(2026, 12, 6), "", (2026, 12)),
    ],
)
def test_month_selection(freeze, now, report_month, expected):
    freeze(now, report_month)
    assert Config.get_current_month_info() == expected


@pytest.mark.parametrize("report_month", ["2026-12", "2027-03", "2026-13", "November"])
def test_unfinished_or_malformed_month_is_refused(freeze, report_month):
    freeze(real_datetime(2026, 12, 6), report_month)
    with pytest.raises(ValueError):
        Config.get_current_month_info()


@pytest.mark.parametrize(
    "on_time, late, report_month",
    [
        (real_datetime(2026, 12, 1, 10), real_datetime(2026, 12, 6), "2026-11"),
        (real_datetime(2027, 1, 1, 10), real_datetime(2027, 1, 2), "2026-12"),
    ],
)
def test_a_late_run_matches_an_on_time_one(freeze, feed, on_time, late, report_month):
    freeze(on_time)
    expected = YTDAnalyzer(feed).analyze_ytd()
    freeze(late, report_month)
    analyzer = YTDAnalyzer(feed)
    analysis = analyzer.analyze_ytd()

    assert analysis == expected
    assert analyzer._month_is_complete(analysis)


def test_january_run_reports_the_whole_previous_year(freeze, feed, tmp_path):
    """On January 1 the reporting year is last year, not the one just begun."""
    freeze(real_datetime(2027, 1, 2, 7), "2026-12")
    analysis = YTDAnalyzer(feed).analyze_ytd()
    stats = analysis["statistics"]

    assert analysis["current_year"] == 2026
    assert stats["current_month"] == 12
    assert stats["current_ytd_total"] == 48
    assert stats["previous_ytd_total"] == 48
    assert stats["all_time_total"] == 96  # nothing from January 2027
    assert len(analysis["current_daily_cumulative"]) == 365
    assert YTDVisualizer(tmp_path)._period_end(12) == (2026, 31, True)
