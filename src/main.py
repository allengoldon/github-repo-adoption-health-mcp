"""Apify Actor and local CLI / MCP entrypoint for GitHub, npm, PyPI & deps.dev OSS Adoption Radar."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.engine import RadarEngine
from src.mcp_server import run_mcp_http, run_mcp_stdio
from src.models import DEFAULT_TARGETS, SUPPORTED_SORT_MODES, RadarConfig


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="github-repo-adoption-health-mcp",
        description=(
            "Evaluate open-source GitHub repositories and npm/PyPI packages via official "
            "unauthenticated JSON APIs (api.github.com, api.npmjs.org, pypistats.org, "
            "api.deps.dev/v3alpha) with 0-100 OSS Adoption Velocity, Release Cadence, "
            "Bus-Factor Resilience, and Maintainer Responsiveness scoring."
        ),
    )
    parser.add_argument(
        "--targets",
        type=str,
        default="",
        help=(
            "Comma-separated targets ('owner/repo', GitHub URL, 'npm:pkg', 'pypi:pkg', "
            "or 'owner/repo|pypi:pkg'). Defaults to flagship MCP/Python/JS repos."
        ),
    )
    parser.add_argument(
        "--github-repos",
        type=str,
        default="",
        help="Comma-separated additional GitHub repositories.",
    )
    parser.add_argument(
        "--npm-packages",
        type=str,
        default="",
        help="Comma-separated npm package names.",
    )
    parser.add_argument(
        "--pypi-packages",
        type=str,
        default="",
        help="Comma-separated PyPI package names.",
    )
    parser.add_argument(
        "--no-commit-activity",
        action="store_true",
        help="Disable GitHub /stats/commit_activity lookups.",
    )
    parser.add_argument(
        "--no-community-profile",
        action="store_true",
        help="Disable GitHub /community/profile lookups.",
    )
    parser.add_argument(
        "--no-contributors",
        action="store_true",
        help="Disable GitHub /contributors lookups.",
    )
    parser.add_argument(
        "--no-deps-dev",
        action="store_true",
        help="Disable api.deps.dev/v3alpha lookups.",
    )
    parser.add_argument(
        "--no-downloads",
        action="store_true",
        help="Disable npm/PyPI download lookups.",
    )
    parser.add_argument(
        "--sort-by",
        choices=SUPPORTED_SORT_MODES,
        default="overall_desc",
        help="Sort order for scored OSS signals.",
    )
    parser.add_argument(
        "--min-health-score",
        type=int,
        default=0,
        help="Minimum overall health score filter (0-100).",
    )
    parser.add_argument(
        "--max-repos",
        type=int,
        default=10,
        help="Maximum targets evaluated per run (1-25).",
    )
    parser.add_argument(
        "--user-agent",
        type=str,
        default="",
        help="Optional descriptive User-Agent header.",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=None,
        help="Optional finite PPE budget cap in USD.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format for local CLI execution.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the full JSON report.",
    )
    parser.add_argument(
        "--output-md",
        type=str,
        default=None,
        help="Optional file path to write OSS_ADOPTION_BRIEF.md.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.",
    )
    parser.add_argument(
        "--mcp-http",
        action="store_true",
        help="Run as a Hosted JSON-RPC 2.0 HTTP MCP server (default 127.0.0.1:8080).",
    )
    parser.add_argument(
        "--http-host",
        type=str,
        default="127.0.0.1",
        help="Bind host for --mcp-http mode.",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=8080,
        help="Bind port for --mcp-http mode.",
    )
    return parser


def _config_from_cli_args(args: argparse.Namespace) -> RadarConfig:
    raw: Dict[str, Any] = {
        "targets": args.targets if args.targets else list(DEFAULT_TARGETS),
        "github_repos": args.github_repos,
        "npm_packages": args.npm_packages,
        "pypi_packages": args.pypi_packages,
        "include_commit_activity": not args.no_commit_activity,
        "include_community_profile": not args.no_community_profile,
        "include_contributors": not args.no_contributors,
        "include_deps_dev": not args.no_deps_dev,
        "include_package_downloads": not args.no_downloads,
        "sort_by": args.sort_by,
        "min_health_score": args.min_health_score,
        "max_repos": args.max_repos,
        "user_agent": args.user_agent,
    }
    if not args.targets and (args.github_repos or args.npm_packages or args.pypi_packages):
        raw["targets"] = ""
    if args.max_budget_usd is not None:
        raw["max_budget_usd"] = args.max_budget_usd

    return RadarConfig.from_input(
        raw,
        env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
        env_user_agent=os.environ.get("OSS_RADAR_USER_AGENT"),
    )


def run_cli(
    argv: Optional[Sequence[str]] = None,
    engine: Optional[RadarEngine] = None,
) -> int:
    """Execute the standalone CLI, stdio MCP server, or HTTP MCP server."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio(engine=engine)
    if args.mcp_http:
        return run_mcp_http(host=args.http_host, port=args.http_port, engine=engine)

    config = _config_from_cli_args(args)
    active_engine = engine or RadarEngine()
    result = active_engine.run(config)
    summary = result.to_summary_dict()

    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(result.markdown_brief, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(result.markdown_brief)
    else:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


async def run_apify_actor() -> None:
    """Run inside the Apify platform runtime (Batch Actor or Standby Hosted MCP)."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        if os.environ.get("APIFY_META_ORIGIN", "").strip().upper() == "STANDBY":
            standby_port = int(os.environ.get("ACTOR_STANDBY_PORT", "8080"))
            Actor.log.info(
                f"Starting GitHub OSS Adoption Radar Hosted MCP HTTP server on 0.0.0.0:{standby_port}"
            )
            await asyncio.to_thread(
                run_mcp_http, "0.0.0.0", standby_port, RadarEngine()
            )
            return

        raw_input = await Actor.get_input() or {}
        config = RadarConfig.from_input(
            raw_input,
            env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
            env_user_agent=os.environ.get("OSS_RADAR_USER_AGENT"),
        )
        engine = RadarEngine()
        result = await asyncio.to_thread(engine.run, config)

        charge_fn = getattr(Actor, "charge", None)
        if callable(charge_fn):
            for event_name, count in result.billing.get("events", {}).items():
                if count > 0:
                    try:
                        await charge_fn(event_name=event_name, count=int(count))
                    except Exception as exc:  # pragma: no cover - platform SDK fallback
                        Actor.log.warning(
                            f"PPE charge warning for {event_name} x{count}: {exc}"
                        )

        if result.signals:
            await Actor.push_data([item.to_dict() for item in result.signals])

        await Actor.set_value("OUTPUT", result.to_summary_dict())
        await Actor.set_value(
            "OSS_ADOPTION_BRIEF.md",
            result.markdown_brief,
            content_type="text/markdown",
        )
        Actor.log.info(
            f"Completed OSS Adoption Radar run: evaluated={result.total_evaluated}, "
            f"returned={result.total_returned}, total_usd={result.billing.get('total_usd')}"
        )


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())
