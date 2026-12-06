"""Statistics on CISA's Known Exploited Vulnerabilities (KEV) catalog."""

from typing import Optional

import pandas as pd


class KEVAnalyzer:
    """Analyze additions to the KEV catalog.

    KEV and NVD run on different clocks. A CVE is usually added to KEV after it
    is published, sometimes years after, so "added in May" and "published in
    May" are different sets and are reported separately.
    """

    def analyze(
        self,
        kev: pd.DataFrame,
        published: pd.DataFrame,
        year: int,
        month: Optional[int] = None,
        today: Optional[pd.Timestamp] = None,
        top_n: int = 5,
    ) -> dict:
        """Analyze KEV additions for one month, or a year when month is None.

        Args:
            kev: Catalog from load_kev
            published: CVEs published in the same period, with a 'cve_id' column
            year: Year to report on
            month: Month to report on, or None for the full year
            today: Date of the run; defaults to now
            top_n: Number of vendors to list

        Returns:
            Dictionary of KEV statistics, empty if there is nothing to report
        """
        if kev.empty:
            return {}

        today = (today or pd.Timestamp.now()).normalize()
        start = pd.Timestamp(year, month or 1, 1)
        full_end = pd.Timestamp(year, month or 12, 1) + pd.offsets.MonthEnd(0)
        in_progress = today <= full_end
        end = min(today, full_end)

        known = kev[kev["date_added"] <= end]
        if known.empty:
            return {}
        added = known[known["date_added"] >= start]
        # Reserved in an earlier year, which is as close to "old bug" as the
        # catalog gets on its own: it carries no publication date.
        id_year = added["cve_id"].str.extract(r"^CVE-(\d{4})-")[0].astype(float)

        result: dict = {
            "kev_additions": len(added),
            "kev_ransomware": int((added["ransomware"] == "Known").sum()),
            "kev_older_ids": int((id_year < year).sum()),
        }
        if "cve_id" in published.columns:
            result["kev_published"] = int(
                published["cve_id"].isin(known["cve_id"]).sum()
            )

        # A part-month is not comparable with the whole one before it.
        if month is not None and not in_progress:
            prior_start = start - pd.DateOffset(months=1)
            result["kev_prior_month"] = self._count(kev, prior_start, start)

        # The same dates a year earlier. DateOffset turns Feb 29 into Feb 28.
        day_after = end + pd.Timedelta(days=1)
        year_start = pd.Timestamp(year, 1, 1)
        one_year = pd.DateOffset(years=1)
        result["kev_ytd"] = self._count(kev, year_start, day_after)
        result["kev_prior_ytd"] = self._count(
            kev, year_start - one_year, day_after - one_year
        )
        result["kev_total"] = len(known)

        # Ties rank by name, so the same input always gives the same table.
        vendors = sorted(
            added["vendor"].value_counts().items(), key=lambda v: (-v[1], v[0])
        )
        result["kev_top_vendors"] = {name: int(n) for name, n in vendors[:top_n]}

        result["kev_monthly_counts"] = {
            f"{period}": self._count(known, period.start_time, (period + 1).start_time)
            for period in pd.period_range(year_start, end, freq="M")
        }
        return result

    @staticmethod
    def _count(kev: pd.DataFrame, start: pd.Timestamp, before: pd.Timestamp) -> int:
        """Count additions from start up to, but not including, before."""
        dates = kev["date_added"]
        return int(((dates >= start) & (dates < before)).sum())
