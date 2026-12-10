"""Unit tests for RadarEngine, 0-100 scoring pillars, Zero-PII scrubbing, and rate-limit fallback."""

from __future__ import annotations

import datetime as dt
import json
import unittest
from typing import Any, Dict

from src.engine import RadarEngine
from src.fetcher import HttpNotFoundError, JsonFetchResult, RateLimitError
from src.models import RadarConfig, parse_target_spec


class _StubFetcher:
    def __init__(self, routes: Dict[str, Any]):
        self._routes = routes

    def get_json_with_meta(self, url: str) -> JsonFetchResult:
        if url not in self._routes:
            raise HttpNotFoundError(f"404: {url}")
        val = self._routes[url]
        if isinstance(val, Exception):
            raise val
        if isinstance(val, JsonFetchResult):
            return val
        return JsonFetchResult(status=200, data=val, rate_limit_remaining=50)

    def get_json(self, url: str) -> Any:
        return self.get_json_with_meta(url).data


def _fixed_now() -> dt.datetime:
    return dt.datetime(2026, 12, 10, 12, 0, 0, tzinfo=dt.timezone.utc)


class EngineAndScoringTests(unittest.TestCase):
    def test_target_spec_parsing(self) -> None:
        s1 = parse_target_spec("https://github.com/fastapi/fastapi.git")
        self.assertIsNotNone(s1)
        assert s1 is not None
        self.assertEqual(s1.github_repo, "fastapi/fastapi")
        self.assertEqual(s1.ecosystem, "pypi")
        self.assertEqual(s1.package_name, "fastapi")

        s2 = parse_target_spec("npm:@modelcontextprotocol/sdk")
        self.assertIsNotNone(s2)
        assert s2 is not None
        self.assertEqual(s2.ecosystem, "npm")
        self.assertEqual(s2.package_name, "@modelcontextprotocol/sdk")

        s3 = parse_target_spec("modelcontextprotocol/python-sdk|pypi:mcp")
        self.assertIsNotNone(s3)
        assert s3 is not None
        self.assertEqual(s3.github_repo, "modelcontextprotocol/python-sdk")
        self.assertEqual(s3.package_name, "mcp")

    def test_full_pipeline_scoring_and_zero_pii_scrubbing(self) -> None:
        routes: Dict[str, Any] = {
            "https://api.github.com/repos/fastapi/fastapi": {
                "full_name": "fastapi/fastapi",
                "description": "FastAPI framework contact dev@example.com or 415-555-0199 at 123 Main Street.",
                "homepage": "https://fastapi.tiangolo.com/",
                "language": "Python",
                "stargazers_count": 95000,
                "forks_count": 9000,
                "subscribers_count": 800,
                "open_issues_count": 45,
                "pushed_at": "2026-12-09T10:00:00Z",
                "archived": False,
                "disabled": False,
                "license": {"spdx_id": "MIT"},
                "topics": ["python", "api"],
                "author_email": "leak@private.org",
            },
            "https://api.github.com/repos/fastapi/fastapi/releases?per_page=15": [
                {
                    "tag_name": "0.115.6",
                    "published_at": "2026-12-05T10:00:00Z",
                    "draft": False,
                    "author": {"login": "tiangolo", "email": "secret@private.org"},
                },
                {
                    "tag_name": "0.115.5",
                    "published_at": "2026-11-15T10:00:00Z",
                    "draft": False,
                },
                {
                    "tag_name": "0.115.0",
                    "published_at": "2026-08-01T10:00:00Z",
                    "draft": False,
                },
            ],
            "https://api.github.com/repos/fastapi/fastapi/stats/commit_activity": [
                {"total": 20, "week": 1700000000 + i * 604800} for i in range(52)
            ],
            "https://api.github.com/repos/fastapi/fastapi/community/profile": {
                "health_percentage": 85,
                "files": {
                    "readme": {"url": "https://api.github.com/..."},
                    "license": {"url": "https://api.github.com/..."},
                    "contributing": {"url": "https://api.github.com/..."},
                    "code_of_conduct": {"url": "https://api.github.com/..."},
                },
            },
            "https://api.github.com/repos/fastapi/fastapi/contributors?per_page=15": [
                {"login": "tiangolo", "contributions": 500, "type": "User"},
                {"login": "contrib2", "contributions": 250, "type": "User"},
                {"login": "contrib3", "contributions": 200, "type": "User"},
                {"login": "contrib4", "contributions": 150, "type": "User"},
                {"login": "contrib5", "contributions": 120, "type": "User"},
                {"login": "dependabot[bot]", "contributions": 300, "type": "Bot"},
            ],
            "https://pypistats.org/api/packages/fastapi/recent": {
                "data": {"last_day": 1800000, "last_week": 12500000, "last_month": 50000000},
                "package": "fastapi",
            },
            "https://api.deps.dev/v3alpha/systems/pypi/packages/fastapi": {
                "versions": [
                    {"versionKey": {"version": f"0.{i}.0"}, "isDefault": i == 49}
                    for i in range(50)
                ]
            },
            "https://api.deps.dev/v3alpha/systems/pypi/packages/fastapi/versions/0.49.0": {
                "advisoryKeys": [],
                "relatedProjects": [],
            },
            "https://api.deps.dev/v3alpha/projects/github.com%2Ffastapi%2Ffastapi": {
                "scorecard": {
                    "date": "2026-12-01T00:00:00Z",
                    "overallScore": 8.6,
                    "checks": [
                        {"name": "Maintained", "score": 10},
                        {"name": "Code-Review", "score": 9},
                        {"name": "Security-Policy", "score": 10},
                    ],
                }
            },
        }

        engine = RadarEngine(fetcher=_StubFetcher(routes), now_fn=_fixed_now)  # type: ignore[arg-type]
        config = RadarConfig.from_input({"targets": ["fastapi/fastapi"]})
        result = engine.run(config)

        self.assertEqual(result.total_returned, 1)
        sig = result.signals[0]
        self.assertEqual(sig.repo, "fastapi/fastapi")
        self.assertGreaterEqual(sig.overall_score, 85.0)
        self.assertGreaterEqual(sig.adoption_velocity_score, 85.0)
        self.assertGreaterEqual(sig.release_cadence_score, 80.0)
        self.assertGreaterEqual(sig.bus_factor_score, 75.0)
        self.assertGreaterEqual(sig.maintainer_responsiveness_score, 85.0)
        self.assertEqual(sig.human_contributors_sampled, 5)
        self.assertEqual(sig.bot_contributors_sampled, 1)
        self.assertEqual(sig.downloads_last_30d, 50_000_000)
        self.assertEqual(sig.openssf_scorecard_overall, 8.6)
        self.assertAlmostEqual(result.billing["total_usd"], 0.020, places=6)

        # Zero-PII verification across JSON & Markdown brief
        serialized = json.dumps(result.to_summary_dict()) + "\n" + result.markdown_brief
        self.assertNotIn("dev@example.com", serialized)
        self.assertNotIn("secret@private.org", serialized)
        self.assertNotIn("leak@private.org", serialized)
        self.assertNotIn("415-555-0199", serialized)
        self.assertNotIn("123 Main Street", serialized)
        self.assertIn("[REDACTED-EMAIL]", serialized)
        self.assertIn("[REDACTED-PHONE]", serialized)
        self.assertIn("[REDACTED-ADDRESS]", serialized)

    def test_graceful_github_rate_limit_degradation(self) -> None:
        routes: Dict[str, Any] = {
            "https://api.github.com/repos/expressjs/express": RateLimitError(
                "Rate limit hit (HTTP 403)", remaining=0
            ),
            "https://api.npmjs.org/downloads/point/last-week/express": {"downloads": 35000000},
            "https://api.npmjs.org/downloads/point/last-month/express": {"downloads": 145000000},
            "https://api.deps.dev/v3alpha/systems/npm/packages/express": {
                "versions": [{"versionKey": {"version": "4.21.1"}, "isDefault": True}]
            },
            "https://api.deps.dev/v3alpha/projects/github.com%2Fexpressjs%2Fexpress": {
                "scorecard": {"overallScore": 8.5, "date": "2026-12-01", "checks": []}
            },
        }
        engine = RadarEngine(fetcher=_StubFetcher(routes), now_fn=_fixed_now)  # type: ignore[arg-type]
        config = RadarConfig.from_input({"targets": ["expressjs/express"]})
        result = engine.run(config)

        self.assertTrue(result.github_rate_limited)
        self.assertEqual(result.total_returned, 1)
        sig = result.signals[0]
        self.assertEqual(sig.downloads_last_7d, 35_000_000)
        self.assertEqual(sig.downloads_last_30d, 145_000_000)
        self.assertIn("RATE_LIMITED_PARTIAL", sig.risk_flags)

    def test_single_maintainer_and_archived_repo_flags(self) -> None:
        routes: Dict[str, Any] = {
            "https://api.github.com/repos/legacy/tool": {
                "full_name": "legacy/tool",
                "description": "Legacy tool",
                "language": "Python",
                "stargazers_count": 50,
                "forks_count": 5,
                "subscribers_count": 2,
                "open_issues_count": 30,
                "pushed_at": "2023-01-01T00:00:00Z",
                "archived": True,
                "disabled": False,
                "license": None,
            },
            "https://api.github.com/repos/legacy/tool/releases?per_page=15": [
                {"tag_name": "v0.1.0", "published_at": "2023-01-01T00:00:00Z", "draft": False}
            ],
            "https://api.github.com/repos/legacy/tool/stats/commit_activity": [],
            "https://api.github.com/repos/legacy/tool/community/profile": {
                "health_percentage": 25,
                "files": {},
            },
            "https://api.github.com/repos/legacy/tool/contributors?per_page=15": [
                {"login": "solo-dev", "contributions": 100, "type": "User"}
            ],
        }
        engine = RadarEngine(fetcher=_StubFetcher(routes), now_fn=_fixed_now)  # type: ignore[arg-type]
        config = RadarConfig.from_input({"targets": ["legacy/tool"], "includeDepsDev": False})
        result = engine.run(config)
        sig = result.signals[0]
        self.assertEqual(sig.traction_tier, "ARCHIVED")
        self.assertLessEqual(sig.overall_score, 25.0)
        self.assertIn("ARCHIVED_REPO", sig.risk_flags)
        self.assertIn("SINGLE_MAINTAINER_BUS_FACTOR", sig.risk_flags)
        self.assertIn("STALE_RELEASE_CADENCE", sig.risk_flags)
        self.assertIn("MISSING_OR_UNCLEAR_LICENSE", sig.risk_flags)


if __name__ == "__main__":
    unittest.main()
