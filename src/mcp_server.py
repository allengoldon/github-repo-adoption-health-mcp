"""Hosted HTTP and JSON-RPC 2.0 stdio MCP Server for GitHub, npm, PyPI & deps.dev OSS Adoption Radar."""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.billing import get_pricing_plan_dict
from src.engine import RadarEngine
from src.models import RadarConfig, parse_optional_budget_usd
from src.sources import get_supported_sources_catalog

MCP_PROTOCOL_VERSION: str = "2024-11-05"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return get_pricing_plan_dict()


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "analyze_oss_adoption_health",
        "description": (
            "Evaluate open-source GitHub repositories and npm/PyPI packages via official "
            "unauthenticated JSON APIs (api.github.com, api.npmjs.org, pypistats.org, "
            "api.deps.dev/v3alpha), returning 0-100 OSS Adoption Velocity, Release Cadence, "
            "Bus-Factor Resilience, and Maintainer Responsiveness scores with Zero-PII scrubbing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of targets ('owner/repo', GitHub URL, 'npm:pkg', 'pypi:pkg', or 'owner/repo|pypi:pkg').",
                },
                "npm_packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional npm package names to analyze and link to GitHub.",
                },
                "pypi_packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional PyPI package names to analyze and link to GitHub.",
                },
                "include_commit_activity": {"type": "boolean", "default": True},
                "include_community_profile": {"type": "boolean", "default": True},
                "include_contributors": {"type": "boolean", "default": True},
                "include_deps_dev": {"type": "boolean", "default": True},
                "include_package_downloads": {"type": "boolean", "default": True},
                "sort_by": {
                    "type": "string",
                    "description": "Sort mode: overall_desc, adoption_desc, cadence_desc, bus_factor_asc, stars_desc.",
                    "default": "overall_desc",
                },
                "min_health_score": {"type": "integer", "default": 0},
                "max_repos": {"type": "integer", "default": 10},
                "max_budget_usd": {"type": "number"},
            },
        },
    },
    {
        "name": "lookup_repo_traction",
        "description": (
            "Deep single-repository OSS adoption and health lookup combining GitHub repo/releases/"
            "commit_activity/community_profile/contributors with npm or PyPI download velocity "
            "and deps.dev OpenSSF Scorecard checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "GitHub repository ('owner/repo' or full URL, e.g. 'fastapi/fastapi').",
                },
                "npm_package": {
                    "type": "string",
                    "description": "Optional explicit npm package name (e.g. '@modelcontextprotocol/sdk').",
                },
                "pypi_package": {
                    "type": "string",
                    "description": "Optional explicit PyPI package name (e.g. 'mcp').",
                },
                "max_budget_usd": {"type": "number"},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "lookup_package_downloads",
        "description": (
            "Fast package download traction lookup via api.npmjs.org (last-week & last-month) "
            "or pypistats.org (/api/packages/{pkg}/recent) plus api.deps.dev/v3alpha version & "
            "OpenSSF Scorecard telemetry."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ecosystem": {
                    "type": "string",
                    "description": "'npm' or 'pypi'.",
                },
                "package_name": {
                    "type": "string",
                    "description": "Package name (e.g., 'express', '@modelcontextprotocol/sdk', 'fastapi', 'mcp').",
                },
                "include_deps_dev": {"type": "boolean", "default": True},
                "max_budget_usd": {"type": "number"},
            },
            "required": ["ecosystem", "package_name"],
        },
    },
    {
        "name": "get_oss_adoption_brief",
        "description": (
            "Generate OSS_ADOPTION_BRIEF.md executive Markdown brief ranking OSS Adoption Velocity, "
            "Release Cadence, Bus-Factor Resilience, and Maintainer Responsiveness."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "npm_packages": {"type": "array", "items": {"type": "string"}},
                "pypi_packages": {"type": "array", "items": {"type": "string"}},
                "sort_by": {"type": "string", "default": "overall_desc"},
                "max_repos": {"type": "integer", "default": 5},
            },
        },
    },
    {
        "name": "list_oss_telemetry_sources",
        "description": (
            "List allowlisted official GitHub, npm, PyPI & deps.dev JSON APIs, 0-100 scoring "
            "pillar definitions, DNS-pinned SSRF/Zero-PII controls, and PPE pricing schedule."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "oss-adoption-radar://sources",
        "name": "Official OSS Telemetry Endpoints & Compliance",
        "description": "Allowlisted GitHub, npm, PyPI, and deps.dev APIs plus Zero-PII/SSRF controls.",
        "mimeType": "application/json",
    },
    {
        "uri": "oss-adoption-radar://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event definitions and USD rates.",
        "mimeType": "application/json",
    },
]


class GitHubAdoptionRadarMcpServer:
    """Stateless JSON-RPC 2.0 MCP Server wrapping RadarEngine (stdio + HTTP)."""

    def __init__(self, engine: Optional[RadarEngine] = None) -> None:
        self._engine = engine or RadarEngine()

    def handle_request(self, request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(request, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "github-repo-adoption-health-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        env_ua = os.environ.get("OSS_RADAR_USER_AGENT")

        if tool_name == "list_oss_telemetry_sources":
            return self._tool_ok(req_id, get_supported_sources_catalog())

        if tool_name == "analyze_oss_adoption_health":
            config = RadarConfig.from_input(arguments, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "lookup_repo_traction":
            repo = str(arguments.get("repo") or "").strip()
            if not repo:
                return self._error(req_id, -32602, "Missing required argument: repo.")
            npm_pkg = str(arguments.get("npm_package") or arguments.get("npmPackage") or "").strip()
            pypi_pkg = str(arguments.get("pypi_package") or arguments.get("pypiPackage") or "").strip()
            budget_usd = parse_optional_budget_usd(
                arguments.get("max_budget_usd", arguments.get("maxBudgetUsd"))
            )
            try:
                payload = self._engine.lookup_repo(
                    repo_or_url=repo,
                    npm_package=npm_pkg,
                    pypi_package=pypi_pkg,
                    max_budget_usd=budget_usd,
                    user_agent=env_ua or "",
                )
            except Exception as exc:
                return self._tool_error(req_id, f"Error evaluating repository '{repo}': {exc}")
            return self._tool_ok(req_id, payload)

        if tool_name == "lookup_package_downloads":
            eco = str(arguments.get("ecosystem") or "").strip()
            pkg = str(arguments.get("package_name") or arguments.get("packageName") or "").strip()
            if not eco or not pkg:
                return self._error(
                    req_id, -32602, "Missing required arguments: ecosystem and package_name."
                )
            include_deps = bool(arguments.get("include_deps_dev", True))
            budget_usd = parse_optional_budget_usd(
                arguments.get("max_budget_usd", arguments.get("maxBudgetUsd"))
            )
            try:
                payload = self._engine.lookup_package_downloads(
                    ecosystem=eco,
                    package_name=pkg,
                    include_deps_dev=include_deps,
                    max_budget_usd=budget_usd,
                    user_agent=env_ua or "",
                )
            except Exception as exc:
                return self._tool_error(req_id, f"Error looking up package '{eco}:{pkg}': {exc}")
            return self._tool_ok(req_id, payload)

        if tool_name == "get_oss_adoption_brief":
            config = RadarConfig.from_input(arguments, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": result.markdown_brief}],
                    "structuredContent": {
                        "run_timestamp": result.run_timestamp,
                        "total_returned": result.total_returned,
                        "billing": result.billing,
                        "markdown_brief": result.markdown_brief,
                    },
                    "isError": False,
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

    def _tool_ok(self, req_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(payload, indent=2, ensure_ascii=True),
                    }
                ],
                "structuredContent": payload,
                "isError": False,
            },
        )

    def _tool_error(self, req_id: Any, message: str) -> Dict[str, Any]:
        return self._result(
            req_id,
            {
                "content": [{"type": "text", "text": message}],
                "isError": True,
            },
        )

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "oss-adoption-radar://sources":
            text = json.dumps(
                get_supported_sources_catalog(), indent=2, ensure_ascii=True
            )
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        if uri == "oss-adoption-radar://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
                out_stream.flush()

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def make_mcp_http_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[RadarEngine] = None,
) -> ThreadingHTTPServer:
    """Create a Hosted/Streamable JSON-RPC 2.0 HTTP server wrapping GitHubAdoptionRadarMcpServer."""
    mcp = GitHubAdoptionRadarMcpServer(engine=engine)

    class _McpHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/health", "/healthz"):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "server": "github-repo-adoption-health-mcp",
                        "version": __version__,
                        "mcp_endpoint": "/mcp",
                    },
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > 1_048_576:
                self._send_json(400, {"error": "Invalid request body size"})
                return
            raw = self.rfile.read(length)
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    },
                )
                return
            resp = mcp.handle_request(req_obj)
            if resp is None:
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(200, resp)

    return ThreadingHTTPServer((host, port), _McpHttpHandler)


def run_mcp_stdio(engine: Optional[RadarEngine] = None) -> int:
    server = GitHubAdoptionRadarMcpServer(engine=engine)
    server.serve_stdio()
    return 0


def run_mcp_http(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[RadarEngine] = None,
) -> int:
    httpd = make_mcp_http_server(host=host, port=port, engine=engine)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
