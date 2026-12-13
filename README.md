# GitHub, npm, PyPI & deps.dev OSS Adoption & Health Radar MCP

Measure real-world open-source **OSS Adoption Velocity**, **Release Cadence**, **Bus-Factor Resilience**, and **Maintainer Responsiveness** (`0–100`) using **100% official, free, unauthenticated public JSON APIs** — packaged as an **Apify Store Actor (Pay-Per-Event)**, zero-dependency Python CLI, and **Hosted/Stdio Model Context Protocol (MCP) Server** (`uvx` zero-clone ready).

Built for **technical due-diligence teams, platform engineering, AppSec / OSS governance reviewers, DevRel / ecosystem analysts, and AI coding agents** comparing open-source libraries before adopting them into production.

---

## Official Public JSON APIs Queried (Zero Keys, Zero Scraping)

| Source | Official Endpoint(s) | Signals Collected |
| --- | --- | --- |
| **GitHub REST API** | `api.github.com/repos/{owner}/{repo}`, `/releases`, `/stats/commit_activity`, `/community/profile`, `/contributors` | Stars, forks, subscribers, open issues, push freshness, release cadence, 4w/12w/52w commits, governance files, Zero-PII contributor breadth |
| **npm Downloads & Registry** | `api.npmjs.org/downloads/point/last-week/{pkg}`, `/last-month/{pkg}`, `registry.npmjs.org/{pkg}` | Weekly & monthly download volume, run-rate momentum, GitHub repository auto-discovery |
| **PyPI & PyPI Stats** | `pypistats.org/api/packages/{pkg}/recent`, `pypi.org/pypi/{pkg}/json` | Last-day, last-week, and last-month PyPI downloads, GitHub repository auto-discovery |
| **deps.dev v3alpha** | `api.deps.dev/v3alpha/systems/{system}/packages/{pkg}`, `/projects/{project_id}` | Published version count, advisory count, and **OpenSSF Scorecard** (`overallScore`, `Maintained`, `Code-Review`, `Security-Policy`) |

---

## 0–100 Scoring Pillars

- **OSS Adoption Velocity (`0–100`, 35% weight):** GitHub stars, forks, watchers, npm/PyPI 7-day & 30-day downloads, weekly run-rate momentum, and `deps.dev` published version depth.
- **Release Cadence (`0–100`, 25% weight):** Days since latest release, 90d/365d release frequency, 4w/12w/52w commit activity, and push freshness (gracefully falls back when GitHub `/stats/commit_activity` returns HTTP `202` computing).
- **Bus-Factor Resilience (`0–100`, 20% weight):** Non-bot human contributor breadth, top-1 contributor commit share concentration, community profile governance (`CONTRIBUTING.md`, `LICENSE`, `CODE_OF_CONDUCT.md`), and OpenSSF `Code-Review`.
- **Maintainer Responsiveness (`0–100`, 20% weight):** Push recency, release responsiveness, open-issue load vs. community scale, `archived`/`disabled` checks, and OpenSSF `Maintained` & `Security-Policy`.

---

## Security & Compliance by Design

- **DNS-Pinned HTTPS SSRF Allowlist:** Strictly restricts outbound traffic to `api.github.com`, `api.npmjs.org`, `registry.npmjs.org`, `pypistats.org`, `pypi.org`, and `api.deps.dev` over HTTPS port `443`. Blocks private, loopback, CGNAT, link-local, cloud metadata, obfuscated IP literals, and non-allowlisted redirects.
- **32 MiB Bounded Reads:** Enforces a strict `32 MiB` ceiling on both raw HTTP streams and gzip/deflate decompression.
- **Zero-PII Scrubbing:** Commit author emails, maintainer emails, personal phone numbers, street addresses, and SSNs are strictly excluded from fields and scrubbed from free-text descriptions.
- **Graceful Rate-Limit Handling:** Detects GitHub `X-RateLimit-Remaining: 0` (`403`) and `429` responses, respects `Retry-After`, and gracefully degrades to partial telemetry (still returning npm, PyPI, and `deps.dev` metrics) without crashing.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `actor-start` | Charged once per Actor run initialization | `$0.005` |
| `repo-telemetry-query` | Charged per repository telemetry bundle (`api.github.com` + `api.deps.dev`) | `$0.008` |
| `package-downloads-lookup` | Charged per npm or PyPI downloads lookup (`api.npmjs.org` / `pypistats.org`) | `$0.004` |
| `adoption-signal-emitted` | Charged per Zero-PII, 0–100 scored OSS adoption signal emitted | `$0.003` |

Example 4-repo comparison (`modelcontextprotocol/python-sdk`, `fastapi/fastapi`, `expressjs/express`, `pydantic/pydantic`): `$0.005 + 4 × $0.008 + 4 × $0.004 + 4 × $0.003 = $0.065`.

---

## Output Artifacts

1. **Apify Dataset (`items`):** Structured per-repo JSON signals (`overall_score`, `health_grade`, `traction_tier`, all 4 pillar scores, `score_breakdown`, `risk_flags`, GitHub stats, download counts, OpenSSF Scorecard).
2. **Key-Value Store `OUTPUT`:** Full JSON summary report with `average_overall_score`, `combined_30d_package_downloads`, `github_rate_limited`, PPE `billing`, and `signals`.
3. **Key-Value Store `OSS_ADOPTION_BRIEF.md`:** Executive Markdown comparison matrix and deep-dive repository cards.

---

## Local CLI & Zero-Clone `uvx` Usage

No third-party dependencies are required for CLI or MCP server mode (Python 3.9+ standard library only).

```bash
# Run zero-clone via uvx directly from GitHub
uvx --from git+https://github.com/allengoldon/github-repo-adoption-health-mcp \
  github-repo-adoption-health-mcp --targets "modelcontextprotocol/python-sdk,fastapi/fastapi" --format markdown

# Local CLI run exporting JSON + OSS_ADOPTION_BRIEF.md
python3 -B -m src.main \
  --targets "modelcontextprotocol/python-sdk,fastapi/fastapi,expressjs/express" \
  --output-json ./out/oss_health.json \
  --output-md ./out/OSS_ADOPTION_BRIEF.md
```

---

## MCP Server Integration (Stdio & Hosted HTTP)

Start over stdio:

```bash
python3 -B -m src.main --mcp
```

Or via zero-clone `uvx` in Claude Desktop / Cursor / Windsurf:

```json
{
  "mcpServers": {
    "github-repo-adoption-health": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/github-repo-adoption-health-mcp",
        "github-repo-adoption-health-mcp",
        "--mcp"
      ]
    }
  }
}
```

Or start Hosted JSON-RPC 2.0 HTTP mode (`/mcp` and `/health`):

```bash
python3 -B -m src.main --mcp-http --http-host 127.0.0.1 --http-port 8080
```

### Exposed MCP Tools & Resources

- **Tools:** `analyze_oss_adoption_health`, `lookup_repo_traction`, `lookup_package_downloads`, `get_oss_adoption_brief`, `list_oss_telemetry_sources`
- **Resources:** `oss-adoption-radar://sources`, `oss-adoption-radar://pricing`

---

## Testing

```bash
python3 -B -m unittest discover -s tests -v
```

---

## Hosted Cloud MCP & Companion DevPulse Labs Tools

- **Run Hosted on Apify Store:** [Apify Actor (`devpulse_labs/github-repo-adoption-health-mcp`)](https://apify.com/devpulse_labs/github-repo-adoption-health-mcp) — Pay-Per-Event pricing with a free tier.
- **One-Click Hosted MCP Endpoint:** [`https://mcp.apify.com/?actors=devpulse_labs/github-repo-adoption-health-mcp`](https://mcp.apify.com/?actors=devpulse_labs/github-repo-adoption-health-mcp) *(connect Claude Desktop, Cursor, or Windsurf using your Apify API token via `@apify/actors-mcp-server`).*
- **Build Your Own Hardened MCP Servers:** [**MCP Server & AI Agent Guardrail Production Starter Kit (`$29` Starter / `$49` Pro)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript ESM `stdio` + Streamable HTTP templates with SSRF DNS-pinning, token-bucket rate limiting, prompt-injection quarantine, and micro-USD budget circuit breakers.
- **Clip Web Tables & Technical Docs Offline:** [**Web Table & Docs Clipper Pro (`$19` Personal / `$49` Team)**](https://havsoul.gumroad.com/l/web-table-docs-clipper-pro) — 100% client-side Chrome extension (`connect-src 'none'`) exporting HTML tables (`colspan`/`rowspan`) & docs to GFM Markdown, deduplicated JSON, and Excel-safe UTF-8 CSV.
- **Audit Websites for AI Search (GEO/SEO):** [**AI Search GEO/SEO Agency Delivery Kit (`$29` Solo / `$59` Agency)**](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit) + free browser [**DevPulse GEO Tools (`llms.txt`, 14 AI Bots `robots.txt` & JSON-LD)**](https://allengoldon.github.io/llms-txt-geo-tools/).
- **Save 60%+ With the Flagship Bundle:** [**DevPulse All-Access Bundle (`$99` Solo / `$149` Agency Unlimited)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) **(`LIVE!`)** — flagship B2B engineering kits + Unified Audit Runner + All-18 Live Apify MCP Enterprise Bridge.
- **Full Ecosystem Hub:** Explore all 24 MCP servers (18 live on Apify), 13 live Gumroad packs, 16 zero-upload browser suites, 2 live Chrome Web Store extensions, and 1 GitHub Action at [github.com/allengoldon](https://github.com/allengoldon).
