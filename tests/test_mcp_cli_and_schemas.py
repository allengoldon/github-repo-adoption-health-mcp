"""Unit tests for MCP stdio/HTTP server, CLI, and Apify schema contracts."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from src.engine import RadarEngine
from src.main import run_cli
from src.mcp_server import GitHubAdoptionRadarMcpServer, make_mcp_http_server
from tests.test_engine_and_scoring import _StubFetcher, _fixed_now

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


class McpCliAndSchemaTests(unittest.TestCase):
    def _stub_engine(self) -> RadarEngine:
        routes = {
            "https://api.github.com/repos/modelcontextprotocol/python-sdk": {
                "full_name": "modelcontextprotocol/python-sdk",
                "description": "Official Python SDK for Model Context Protocol",
                "language": "Python",
                "stargazers_count": 25000,
                "forks_count": 4200,
                "subscribers_count": 300,
                "open_issues_count": 120,
                "pushed_at": "2026-12-09T12:00:00Z",
                "archived": False,
                "disabled": False,
                "license": {"spdx_id": "MIT"},
            },
            "https://api.github.com/repos/modelcontextprotocol/python-sdk/releases?per_page=15": [
                {"tag_name": "v1.2.0", "published_at": "2026-12-01T12:00:00Z", "draft": False}
            ],
            "https://api.github.com/repos/modelcontextprotocol/python-sdk/stats/commit_activity": [
                {"total": 15} for _ in range(52)
            ],
            "https://api.github.com/repos/modelcontextprotocol/python-sdk/community/profile": {
                "health_percentage": 90,
                "files": {"readme": {}, "license": {}, "contributing": {}},
            },
            "https://api.github.com/repos/modelcontextprotocol/python-sdk/contributors?per_page=15": [
                {"login": "dev1", "contributions": 100, "type": "User"},
                {"login": "dev2", "contributions": 80, "type": "User"},
                {"login": "dev3", "contributions": 60, "type": "User"},
            ],
            "https://pypistats.org/api/packages/mcp/recent": {
                "data": {"last_day": 500000, "last_week": 3500000, "last_month": 15000000}
            },
            "https://api.deps.dev/v3alpha/systems/pypi/packages/mcp": {
                "versions": [{"versionKey": {"version": "1.2.0"}, "isDefault": True}]
            },
            "https://api.deps.dev/v3alpha/projects/github.com%2Fmodelcontextprotocol%2Fpython-sdk": {
                "scorecard": {"overallScore": 8.0, "date": "2026-12-01", "checks": []}
            },
        }
        return RadarEngine(fetcher=_StubFetcher(routes), now_fn=_fixed_now)  # type: ignore[arg-type]

    def test_mcp_stdio_protocol_and_tools(self) -> None:
        server = GitHubAdoptionRadarMcpServer(engine=self._stub_engine())
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "oss-adoption-radar://pricing"},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "analyze_oss_adoption_health",
                    "arguments": {"targets": ["modelcontextprotocol/python-sdk"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "get_oss_adoption_brief",
                    "arguments": {"targets": ["modelcontextprotocol/python-sdk"]},
                },
            },
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()
        server.serve_stdio(stdin=stdin, stdout=stdout)

        responses = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 6)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "github-repo-adoption-health-mcp")
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertIn("analyze_oss_adoption_health", tool_names)
        self.assertIn("lookup_package_downloads", tool_names)

        pricing = json.loads(responses[3]["result"]["contents"][0]["text"])
        self.assertEqual(pricing["pricingModel"], "PAY_PER_EVENT")

        analysis = responses[4]["result"]["structuredContent"]
        self.assertEqual(analysis["total_returned"], 1)
        self.assertEqual(analysis["signals"][0]["package_name"], "mcp")

        brief_text = responses[5]["result"]["content"][0]["text"]
        self.assertIn("OSS_ADOPTION_BRIEF.md", brief_text)

    def test_mcp_http_server_health_and_rpc(self) -> None:
        httpd = make_mcp_http_server(host="127.0.0.1", port=0, engine=self._stub_engine())
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")

            req_body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "lookup_package_downloads",
                        "arguments": {"ecosystem": "pypi", "package_name": "mcp"},
                    },
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=req_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                rpc = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(
                    rpc["result"]["structuredContent"]["downloads_last_30d"], 15_000_000
                )
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cli_writes_json_and_markdown_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "report.json"
            out_md = Path(tmp) / "OSS_ADOPTION_BRIEF.md"
            rc = run_cli(
                [
                    "--targets",
                    "modelcontextprotocol/python-sdk",
                    "--output-json",
                    str(out_json),
                    "--output-md",
                    str(out_md),
                ],
                engine=self._stub_engine(),
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["signals"][0]["repo"], "modelcontextprotocol/python-sdk")

    def test_actor_schemas_and_critical_dataset_fields_empty(self) -> None:
        actor_json = json.loads((PACKAGE_ROOT / ".actor" / "actor.json").read_text("utf-8"))
        dataset_schema = json.loads((PACKAGE_ROOT / ".actor" / "dataset_schema.json").read_text("utf-8"))
        input_schema = json.loads((PACKAGE_ROOT / ".actor" / "input_schema.json").read_text("utf-8"))
        output_schema = json.loads((PACKAGE_ROOT / ".actor" / "output_schema.json").read_text("utf-8"))
        ppe_plan = json.loads((PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json").read_text("utf-8"))
        glama = json.loads((PACKAGE_ROOT / "glama.json").read_text("utf-8"))

        self.assertEqual(actor_json["name"], "github-repo-adoption-health-mcp")
        # CRITICAL Apify Cloud Build check:
        self.assertEqual(dataset_schema["fields"], {})
        self.assertIn("targets", input_schema["properties"])
        self.assertIn("brief", output_schema["properties"])
        self.assertIn("OSS_ADOPTION_BRIEF.md", output_schema["properties"]["brief"]["template"])
        self.assertEqual(ppe_plan["pricingModel"], "PAY_PER_EVENT")
        self.assertEqual(len(ppe_plan["events"]), 4)
        self.assertEqual(glama["maintainers"], ["allengoldon"])


if __name__ == "__main__":
    unittest.main()
