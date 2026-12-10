"""Static catalog of official unauthenticated OSS telemetry APIs and compliance controls."""

from __future__ import annotations

from typing import Any, Dict

from src import __version__
from src.billing import get_pricing_plan_dict


def get_supported_sources_catalog() -> Dict[str, Any]:
    """Return metadata for allowlisted official APIs, scoring pillars, and Zero-PII/SSRF controls."""
    return {
        "server": "github-repo-adoption-health-mcp",
        "version": __version__,
        "publisher": "DevPulse Labs",
        "repository": "https://github.com/allengoldon/github-repo-adoption-health-mcp",
        "catalog": "https://apify.com/devpulse_labs",
        "allowlisted_hosts": [
            "api.github.com",
            "api.npmjs.org",
            "registry.npmjs.org",
            "pypistats.org",
            "pypi.org",
            "api.deps.dev",
        ],
        "official_endpoints": {
            "github_repo": "https://api.github.com/repos/{owner}/{repo}",
            "github_releases": "https://api.github.com/repos/{owner}/{repo}/releases",
            "github_commit_activity": "https://api.github.com/repos/{owner}/{repo}/stats/commit_activity",
            "github_community_profile": "https://api.github.com/repos/{owner}/{repo}/community/profile",
            "github_contributors": "https://api.github.com/repos/{owner}/{repo}/contributors",
            "npm_downloads_week": "https://api.npmjs.org/downloads/point/last-week/{package}",
            "npm_downloads_month": "https://api.npmjs.org/downloads/point/last-month/{package}",
            "npm_registry": "https://registry.npmjs.org/{package}",
            "pypi_downloads_recent": "https://pypistats.org/api/packages/{package}/recent",
            "pypi_metadata": "https://pypi.org/pypi/{package}/json",
            "deps_dev_package": "https://api.deps.dev/v3alpha/systems/{system}/packages/{package}",
            "deps_dev_project": "https://api.deps.dev/v3alpha/projects/{project_id}",
        },
        "scoring_pillars": {
            "adoption_velocity_score": "0-100 composite of GitHub stars/forks/watchers + npm/PyPI 7d & 30d download volume + deps.dev version reach (35% weight).",
            "release_cadence_score": "0-100 composite of days since latest release, 90d/365d release frequency, 4w/12w/52w commit velocity, and push freshness (25% weight).",
            "bus_factor_score": "0-100 composite of human contributor distribution (top-1 concentration, active human count), community profile governance files, and OpenSSF Code-Review (20% weight).",
            "maintainer_responsiveness_score": "0-100 composite of active maintenance status, push recency, OpenSSF Scorecard Maintained & Security-Policy, community profile completeness, and issue/star health (20% weight).",
        },
        "compliance_controls": {
            "authentication_required": False,
            "ssrf_protection": "DNS-pinned HTTPS-only strict allowlist blocking private, loopback, CGNAT, link-local, IMDS, and obfuscated IPs plus cross-host redirects.",
            "max_response_bytes": 32 * 1024 * 1024,
            "rate_limit_handling": "Polite spacing, Retry-After / X-RateLimit-Remaining awareness, HTTP 202 stats-computing fallback, and graceful partial telemetry degradation.",
            "zero_pii_scrubbing": "Commit author emails, maintainer emails, personal phone numbers, street addresses, and SSNs are strictly excluded and scrubbed.",
        },
        "pricing": get_pricing_plan_dict(),
    }
