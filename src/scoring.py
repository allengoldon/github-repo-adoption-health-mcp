"""Deterministic 0-100 scoring for OSS Adoption Velocity, Release Cadence, Bus Factor & Maintainer Responsiveness."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple


def _clamp_100(value: float) -> float:
    return round(max(0.0, min(100.0, float(value))), 1)


def _log_scale(value: int, max_ref: float, max_points: float) -> float:
    if value <= 0 or max_ref <= 1.0:
        return 0.0
    ratio = math.log10(value + 1.0) / math.log10(max_ref + 1.0)
    return min(max_points, max(0.0, ratio * max_points))


def score_adoption_velocity(
    *,
    stars: int,
    forks: int,
    subscribers: int,
    downloads_7d: Optional[int],
    downloads_30d: Optional[int],
    deps_dev_version_count: int,
) -> Tuple[float, Dict[str, Any]]:
    """Compute 0-100 OSS Adoption Velocity score."""
    # GitHub community scale (up to 45 pts)
    stars_pts = _log_scale(stars, max_ref=120_000.0, max_points=30.0)
    forks_pts = _log_scale(forks, max_ref=20_000.0, max_points=10.0)
    subs_pts = _log_scale(subscribers, max_ref=2_000.0, max_points=5.0)

    # Package registry download velocity (up to 45 pts)
    dl_7d = downloads_7d or 0
    dl_30d = downloads_30d or 0
    dl_pts = 0.0
    momentum_pts = 0.0
    run_rate_ratio: Optional[float] = None
    if dl_30d > 0 or dl_7d > 0:
        effective_30d = dl_30d if dl_30d > 0 else dl_7d * 4
        dl_pts = _log_scale(effective_30d, max_ref=100_000_000.0, max_points=35.0)
        if dl_30d > 0 and dl_7d > 0:
            weekly_avg = dl_30d / 4.2857
            run_rate_ratio = round(dl_7d / weekly_avg, 3) if weekly_avg > 0 else None
            if run_rate_ratio is not None:
                if run_rate_ratio >= 1.15:
                    momentum_pts = 10.0
                elif run_rate_ratio >= 0.95:
                    momentum_pts = 7.5
                elif run_rate_ratio >= 0.75:
                    momentum_pts = 5.0
                else:
                    momentum_pts = 2.5
        else:
            momentum_pts = 5.0
    else:
        # Repo without linked registry downloads gets partial credit if stars/forks are strong
        if stars >= 1000:
            dl_pts = 10.0

    # Published version maturity via deps.dev (up to 10 pts)
    versions_pts = _log_scale(deps_dev_version_count, max_ref=250.0, max_points=10.0)

    total = _clamp_100(stars_pts + forks_pts + subs_pts + dl_pts + momentum_pts + versions_pts)
    breakdown = {
        "stars_pts": round(stars_pts, 1),
        "forks_pts": round(forks_pts, 1),
        "subscribers_pts": round(subs_pts, 1),
        "package_downloads_pts": round(dl_pts, 1),
        "download_momentum_pts": round(momentum_pts, 1),
        "versions_maturity_pts": round(versions_pts, 1),
        "weekly_run_rate_ratio": run_rate_ratio,
    }
    return total, breakdown


def score_release_cadence(
    *,
    days_since_latest_release: Optional[int],
    releases_last_90d: int,
    releases_last_365d: int,
    commits_last_4w: int,
    commits_last_12w: int,
    commits_last_52w: int,
    days_since_push: Optional[int],
) -> Tuple[float, Dict[str, Any]]:
    """Compute 0-100 Release Cadence score."""
    # Release recency (up to 35 pts)
    recency_pts = 0.0
    if days_since_latest_release is not None:
        if days_since_latest_release <= 14:
            recency_pts = 35.0
        elif days_since_latest_release <= 45:
            recency_pts = 30.0
        elif days_since_latest_release <= 90:
            recency_pts = 24.0
        elif days_since_latest_release <= 180:
            recency_pts = 16.0
        elif days_since_latest_release <= 365:
            recency_pts = 8.0
        else:
            recency_pts = 2.0
    elif days_since_push is not None:
        # Some active projects ship tags/commits without formal GitHub Releases
        if days_since_push <= 14:
            recency_pts = 20.0
        elif days_since_push <= 60:
            recency_pts = 12.0

    # Release frequency (up to 25 pts)
    freq_pts = min(15.0, releases_last_90d * 4.5) + min(10.0, releases_last_365d * 1.0)
    freq_pts = min(25.0, freq_pts)

    # Commit activity velocity (up to 30 pts)
    commit_4w_pts = _log_scale(commits_last_4w, max_ref=120.0, max_points=15.0)
    commit_52w_pts = _log_scale(commits_last_52w, max_ref=1200.0, max_points=15.0)
    if commits_last_4w == 0 and commits_last_52w == 0 and days_since_push is not None:
        # Fallback when GitHub commit_activity returned HTTP 202 (computing)
        if days_since_push <= 7:
            commit_4w_pts = 10.0
            commit_52w_pts = 10.0
        elif days_since_push <= 30:
            commit_4w_pts = 6.0
            commit_52w_pts = 8.0

    # Push freshness (up to 10 pts)
    push_pts = 0.0
    if days_since_push is not None:
        if days_since_push <= 7:
            push_pts = 10.0
        elif days_since_push <= 30:
            push_pts = 8.0
        elif days_since_push <= 90:
            push_pts = 5.0
        elif days_since_push <= 180:
            push_pts = 2.0

    total = _clamp_100(recency_pts + freq_pts + commit_4w_pts + commit_52w_pts + push_pts)
    breakdown = {
        "release_recency_pts": round(recency_pts, 1),
        "release_frequency_pts": round(freq_pts, 1),
        "commits_4w_pts": round(commit_4w_pts, 1),
        "commits_52w_pts": round(commit_52w_pts, 1),
        "push_freshness_pts": round(push_pts, 1),
        "commits_last_12w": commits_last_12w,
    }
    return total, breakdown


def score_bus_factor_resilience(
    *,
    human_contributors_sampled: int,
    top1_contributor_share_pct: Optional[float],
    community_health_percentage: Optional[int],
    has_contributing_file: Optional[bool],
    has_code_of_conduct: Optional[bool],
    has_license_file: Optional[bool],
    openssf_code_review_score: Optional[float],
) -> Tuple[float, Dict[str, Any]]:
    """Compute 0-100 Bus-Factor Resilience score (higher = stronger multi-maintainer resilience)."""
    # Contributor breadth (up to 35 pts)
    if human_contributors_sampled >= 12:
        breadth_pts = 35.0
    elif human_contributors_sampled >= 8:
        breadth_pts = 30.0
    elif human_contributors_sampled >= 5:
        breadth_pts = 24.0
    elif human_contributors_sampled >= 3:
        breadth_pts = 16.0
    elif human_contributors_sampled == 2:
        breadth_pts = 10.0
    elif human_contributors_sampled == 1:
        breadth_pts = 3.0
    else:
        breadth_pts = 8.0  # Unknown / rate-limited neutral baseline

    # Top-1 contributor decentralization (up to 30 pts)
    concentration_pts = 15.0
    if top1_contributor_share_pct is not None:
        if top1_contributor_share_pct <= 25.0:
            concentration_pts = 30.0
        elif top1_contributor_share_pct <= 45.0:
            concentration_pts = 24.0
        elif top1_contributor_share_pct <= 65.0:
            concentration_pts = 17.0
        elif top1_contributor_share_pct <= 85.0:
            concentration_pts = 10.0
        else:
            concentration_pts = 4.0

    # Governance & onboarding docs (up to 25 pts)
    gov_pts = 0.0
    if community_health_percentage is not None:
        gov_pts += min(15.0, (community_health_percentage / 100.0) * 15.0)
    else:
        gov_pts += 6.0
    if has_contributing_file:
        gov_pts += 4.0
    if has_license_file:
        gov_pts += 4.0
    if has_code_of_conduct:
        gov_pts += 2.0

    # OpenSSF Code-Review signal (up to 10 pts)
    review_pts = 5.0
    if openssf_code_review_score is not None and openssf_code_review_score >= 0:
        review_pts = min(10.0, openssf_code_review_score)

    total = _clamp_100(breadth_pts + concentration_pts + gov_pts + review_pts)
    breakdown = {
        "contributor_breadth_pts": round(breadth_pts, 1),
        "decentralization_pts": round(concentration_pts, 1),
        "governance_docs_pts": round(gov_pts, 1),
        "code_review_pts": round(review_pts, 1),
    }
    return total, breakdown


def score_maintainer_responsiveness(
    *,
    days_since_push: Optional[int],
    days_since_latest_release: Optional[int],
    open_issues_count: int,
    stars: int,
    archived: bool,
    disabled: bool,
    community_health_percentage: Optional[int],
    openssf_maintained_score: Optional[float],
    openssf_security_policy_score: Optional[float],
    has_readme: Optional[bool],
) -> Tuple[float, Dict[str, Any]]:
    """Compute 0-100 Maintainer Responsiveness score."""
    if archived or disabled:
        return 5.0, {
            "active_status_pts": 0.0,
            "push_responsiveness_pts": 0.0,
            "issue_hygiene_pts": 0.0,
            "openssf_maintenance_pts": 5.0,
            "archived_penalty": True,
        }

    # Push & release maintenance responsiveness (up to 45 pts)
    push_pts = 10.0
    if days_since_push is not None:
        if days_since_push <= 3:
            push_pts = 30.0
        elif days_since_push <= 14:
            push_pts = 26.0
        elif days_since_push <= 30:
            push_pts = 21.0
        elif days_since_push <= 90:
            push_pts = 14.0
        elif days_since_push <= 180:
            push_pts = 7.0
        else:
            push_pts = 2.0

    rel_pts = 5.0
    if days_since_latest_release is not None:
        if days_since_latest_release <= 30:
            rel_pts = 15.0
        elif days_since_latest_release <= 90:
            rel_pts = 12.0
        elif days_since_latest_release <= 180:
            rel_pts = 8.0
        else:
            rel_pts = 3.0

    # Issue load ratio relative to stars (up to 20 pts)
    issue_pts = 14.0
    if stars > 0:
        ratio = open_issues_count / max(stars, 100)
        if ratio <= 0.015:
            issue_pts = 20.0
        elif ratio <= 0.04:
            issue_pts = 16.0
        elif ratio <= 0.10:
            issue_pts = 12.0
        else:
            issue_pts = 7.0

    # OpenSSF Maintained + Security Policy + Community Health (up to 35 pts)
    openssf_pts = 0.0
    if openssf_maintained_score is not None and openssf_maintained_score >= 0:
        openssf_pts += min(15.0, openssf_maintained_score * 1.5)
    elif days_since_push is not None and days_since_push <= 30:
        openssf_pts += 11.0
    else:
        openssf_pts += 6.0

    if openssf_security_policy_score is not None and openssf_security_policy_score >= 0:
        openssf_pts += min(8.0, openssf_security_policy_score * 0.8)
    else:
        openssf_pts += 3.0

    if community_health_percentage is not None:
        openssf_pts += min(10.0, (community_health_percentage / 100.0) * 10.0)
    else:
        openssf_pts += 4.0

    if has_readme:
        openssf_pts += 2.0

    total = _clamp_100(push_pts + rel_pts + issue_pts + openssf_pts)
    breakdown = {
        "push_responsiveness_pts": round(push_pts, 1),
        "release_responsiveness_pts": round(rel_pts, 1),
        "issue_hygiene_pts": round(issue_pts, 1),
        "openssf_and_community_pts": round(openssf_pts, 1),
        "archived_penalty": False,
    }
    return total, breakdown


def compute_overall_health(
    *,
    adoption_velocity_score: float,
    release_cadence_score: float,
    bus_factor_score: float,
    maintainer_responsiveness_score: float,
    archived: bool,
    disabled: bool,
    human_contributors_sampled: int,
    top1_contributor_share_pct: Optional[float],
    days_since_latest_release: Optional[int],
    days_since_push: Optional[int],
    commits_last_4w: int,
    commit_activity_status: str,
    license_spdx: str,
    community_health_percentage: Optional[int],
    rate_limited: bool,
) -> Tuple[float, str, str, List[str]]:
    """Combine the 4 pillar scores into overall score, grade, traction tier, and risk flags."""
    overall = _clamp_100(
        0.35 * adoption_velocity_score
        + 0.25 * release_cadence_score
        + 0.20 * bus_factor_score
        + 0.20 * maintainer_responsiveness_score
    )
    if archived or disabled:
        overall = min(overall, 25.0)

    if overall >= 90.0:
        grade = "A+"
    elif overall >= 80.0:
        grade = "A"
    elif overall >= 70.0:
        grade = "B"
    elif overall >= 55.0:
        grade = "C"
    elif overall >= 40.0:
        grade = "D"
    else:
        grade = "F"

    if archived or disabled:
        tier = "ARCHIVED"
    elif overall >= 80.0 and adoption_velocity_score >= 75.0:
        tier = "HYPERGROWTH"
    elif overall >= 62.0:
        tier = "ESTABLISHED"
    elif overall >= 40.0:
        tier = "EMERGING"
    else:
        tier = "STALLED"

    flags: List[str] = []
    if archived:
        flags.append("ARCHIVED_REPO")
    if disabled:
        flags.append("DISABLED_REPO")
    if human_contributors_sampled == 1 or (
        top1_contributor_share_pct is not None and top1_contributor_share_pct >= 80.0
    ):
        flags.append("SINGLE_MAINTAINER_BUS_FACTOR")
    if days_since_latest_release is not None and days_since_latest_release > 365:
        flags.append("STALE_RELEASE_CADENCE")
    if days_since_push is not None and days_since_push > 180:
        flags.append("INACTIVE_COMMIT_STREAM")
    if commit_activity_status == "ok" and commits_last_4w == 0:
        flags.append("ZERO_COMMITS_LAST_4W")
    if not license_spdx or license_spdx.upper() in ("NOASSERTION", "NONE", "UNKNOWN"):
        flags.append("MISSING_OR_UNCLEAR_LICENSE")
    if community_health_percentage is not None and community_health_percentage < 50:
        flags.append("LOW_COMMUNITY_HEALTH")
    if rate_limited:
        flags.append("RATE_LIMITED_PARTIAL")

    return overall, grade, tier, flags
