"""Data models, target normalization, Zero-PII scrubbers, and config helpers."""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

DEFAULT_USER_AGENT: str = (
    "DevPulseLabs github-repo-adoption-health-mcp/0.1.0 support@devpulselabs.org"
)

DEFAULT_TARGETS: Tuple[str, ...] = (
    "modelcontextprotocol/python-sdk",
    "fastapi/fastapi",
    "expressjs/express",
    "pydantic/pydantic",
)

SUPPORTED_SORT_MODES: Tuple[str, ...] = (
    "overall_desc",
    "adoption_desc",
    "cadence_desc",
    "bus_factor_asc",
    "stars_desc",
)

KNOWN_REPO_PACKAGES: Dict[str, Tuple[str, str]] = {
    "modelcontextprotocol/python-sdk": ("pypi", "mcp"),
    "modelcontextprotocol/typescript-sdk": ("npm", "@modelcontextprotocol/sdk"),
    "fastapi/fastapi": ("pypi", "fastapi"),
    "expressjs/express": ("npm", "express"),
    "pydantic/pydantic": ("pypi", "pydantic"),
    "langchain-ai/langchain": ("pypi", "langchain"),
    "langchain-ai/langchainjs": ("npm", "langchain"),
    "vercel/next.js": ("npm", "next"),
    "astral-sh/ruff": ("pypi", "ruff"),
    "tiangolo/sqlmodel": ("pypi", "sqlmodel"),
    "encode/httpx": ("pypi", "httpx"),
    "psf/requests": ("pypi", "requests"),
    "colinhacks/zod": ("npm", "zod"),
    "lodash/lodash": ("npm", "lodash"),
    "axios/axios": ("npm", "axios"),
    "openai/openai-python": ("pypi", "openai"),
    "openai/openai-node": ("npm", "openai"),
    "anthropics/anthropic-sdk-python": ("pypi", "anthropic"),
    "anthropics/anthropic-sdk-typescript": ("npm", "@anthropic-ai/sdk"),
}

PII_FIELD_NAMES = frozenset(
    {
        "email",
        "author_email",
        "committer_email",
        "maintainer_email",
        "phone",
        "phone_number",
        "mobile",
        "address",
        "street_address",
        "mailing_address",
        "home_address",
    }
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_ZIP_PLUS4_RE = re.compile(r"\b\d{5}-\d{4}\b")
_STREET_ADDRESS_RE = re.compile(
    r"\b\d{1,5}\s+[A-Za-z0-9.\s]{2,35}\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way)\b\.?",
    re.IGNORECASE,
)

_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")
_PYPI_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def sanitize_user_agent(raw: Optional[str]) -> str:
    """Return a clean descriptive User-Agent string with control chars stripped."""
    if not raw or not isinstance(raw, str):
        return DEFAULT_USER_AGENT
    no_ctrl = "".join(ch if ord(ch) >= 32 else " " for ch in raw)
    cleaned = " ".join(no_ctrl.split()).strip()
    if len(cleaned) < 5:
        return DEFAULT_USER_AGENT
    return cleaned


def scrub_pii_text(value: Any, max_len: int = 800) -> str:
    """Scrub emails, phone numbers, SSNs, postal ZIP+4, and street addresses."""
    if value is None:
        return ""
    text = " ".join(str(value).split()).strip()
    if not text:
        return ""
    text = _EMAIL_RE.sub("[REDACTED-EMAIL]", text)
    text = _PHONE_RE.sub("[REDACTED-PHONE]", text)
    text = _SSN_RE.sub("[REDACTED-ID]", text)
    text = _ZIP_PLUS4_RE.sub("[REDACTED-POSTAL]", text)
    text = _STREET_ADDRESS_RE.sub("[REDACTED-ADDRESS]", text)
    if len(text) > max_len:
        return text[: max_len - 3].rstrip() + "..."
    return text


def strip_pii_fields(obj: Any) -> Any:
    """Recursively drop sensitive PII keys and scrub nested string values."""
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            key_lower = str(k).strip().lower()
            if key_lower in PII_FIELD_NAMES:
                continue
            cleaned[k] = strip_pii_fields(v)
        return cleaned
    if isinstance(obj, list):
        return [strip_pii_fields(item) for item in obj]
    if isinstance(obj, str):
        return scrub_pii_text(obj)
    return obj


def _clean_string_list(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    items: Iterable[Any]
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        items = value
    else:
        return ()
    seen = set()
    cleaned: List[str] = []
    for raw in items:
        text = str(raw).strip()
        if not text:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
    return tuple(cleaned)


def parse_optional_budget_usd(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(numeric) or numeric <= 0.0:
        return None
    return numeric


def normalize_github_repo(raw: str) -> str:
    """Normalize 'owner/repo' or 'https://github.com/owner/repo(.git)' into 'owner/repo'."""
    text = str(raw or "").strip()
    if not text:
        return ""
    lower = text.lower()
    for prefix in (
        "https://github.com/",
        "http://github.com/",
        "github.com/",
        "https://www.github.com/",
        "git+https://github.com/",
        "ssh://git@github.com/",
        "git@github.com:",
    ):
        if lower.startswith(prefix):
            text = text[len(prefix) :]
            break
    text = text.strip().strip("/")
    if text.endswith(".git"):
        text = text[:-4]
    parts = [p for p in text.split("/") if p]
    if len(parts) < 2:
        return ""
    owner, repo = parts[0], parts[1]
    if not (_REPO_SEGMENT_RE.match(owner) and _REPO_SEGMENT_RE.match(repo)):
        return ""
    return f"{owner}/{repo}"


def extract_github_repo_from_url(url: str) -> str:
    """Extract 'owner/repo' if a URL points to github.com."""
    text = str(url or "").strip()
    if "github.com" not in text.lower():
        return ""
    idx = text.lower().find("github.com")
    tail = text[idx:]
    tail = tail.split("#", 1)[0].split("?", 1)[0]
    return normalize_github_repo(tail)


def normalize_package_spec(ecosystem: str, raw_pkg: str) -> str:
    """Normalize npm or pypi package name cleanly without version suffix."""
    eco = ecosystem.strip().lower()
    pkg = str(raw_pkg or "").strip()
    if not pkg:
        return ""
    if eco == "npm":
        if pkg.startswith("@"):
            parts = pkg.split("/", 1)
            if len(parts) == 2 and "@" in parts[1]:
                pkg = f"{parts[0]}/{parts[1].split('@', 1)[0]}"
        elif "@" in pkg:
            pkg = pkg.split("@", 1)[0]
        pkg = pkg.strip().lower()
        return pkg if _NPM_PKG_RE.match(pkg) else ""
    if eco == "pypi":
        for sep in ("==", ">=", "<=", "~=", "!=", "[", "@"):
            if sep in pkg:
                pkg = pkg.split(sep, 1)[0]
        pkg = pkg.strip().lower().replace("_", "-")
        return pkg if _PYPI_PKG_RE.match(pkg) else ""
    return ""


@dataclass(frozen=True)
class TargetSpec:
    """Normalized OSS target pairing optional GitHub repo and optional npm/PyPI package."""

    raw_input: str
    github_repo: str = ""
    ecosystem: str = ""
    package_name: str = ""

    @property
    def dedup_key(self) -> str:
        if self.github_repo:
            return f"gh:{self.github_repo.lower()}|{self.ecosystem}:{self.package_name.lower()}"
        return f"{self.ecosystem}:{self.package_name.lower()}"

    @property
    def display_name(self) -> str:
        if self.github_repo and self.package_name:
            return f"{self.github_repo} ({self.ecosystem}:{self.package_name})"
        if self.github_repo:
            return self.github_repo
        return f"{self.ecosystem}:{self.package_name}"


def parse_target_spec(raw: str) -> Optional[TargetSpec]:
    """Parse target strings:
    - 'owner/repo'
    - 'https://github.com/owner/repo'
    - 'owner/repo|pypi:mcp' or 'owner/repo|npm:@modelcontextprotocol/sdk'
    - 'npm:express' or 'pypi:fastapi'
    """
    text = str(raw or "").strip()
    if not text:
        return None

    if "|" in text:
        left, right = [p.strip() for p in text.split("|", 1)]
        repo = normalize_github_repo(left)
        eco, pkg = "", ""
        if ":" in right:
            r_eco, r_pkg = right.split(":", 1)
            eco = r_eco.strip().lower()
            if eco in ("npm", "pypi"):
                pkg = normalize_package_spec(eco, r_pkg)
        if not repo and not pkg:
            return None
        return TargetSpec(
            raw_input=text,
            github_repo=repo,
            ecosystem=eco if pkg else "",
            package_name=pkg,
        )

    lower = text.lower()
    if lower.startswith("npm:"):
        pkg = normalize_package_spec("npm", text[4:])
        if not pkg:
            return None
        return TargetSpec(raw_input=text, ecosystem="npm", package_name=pkg)
    if lower.startswith("pypi:"):
        pkg = normalize_package_spec("pypi", text[5:])
        if not pkg:
            return None
        return TargetSpec(raw_input=text, ecosystem="pypi", package_name=pkg)

    repo = normalize_github_repo(text)
    if repo:
        known = KNOWN_REPO_PACKAGES.get(repo.lower())
        if known:
            return TargetSpec(
                raw_input=text,
                github_repo=repo,
                ecosystem=known[0],
                package_name=known[1],
            )
        return TargetSpec(raw_input=text, github_repo=repo)

    return None


@dataclass(frozen=True)
class RadarConfig:
    """Validated runtime configuration for OSS Adoption & Health Radar."""

    targets: Tuple[TargetSpec, ...] = ()
    include_commit_activity: bool = True
    include_community_profile: bool = True
    include_contributors: bool = True
    include_deps_dev: bool = True
    include_package_downloads: bool = True
    sort_by: str = "overall_desc"
    min_health_score: int = 0
    max_repos: int = 10
    user_agent: str = DEFAULT_USER_AGENT
    max_budget_usd: Optional[float] = None

    @classmethod
    def from_input(
        cls,
        raw: Optional[Mapping[str, Any]] = None,
        env_max_charge_usd: Optional[str] = None,
        env_user_agent: Optional[str] = None,
    ) -> "RadarConfig":
        data = dict(raw or {})

        raw_targets = list(_clean_string_list(data.get("targets")))
        raw_gh = list(_clean_string_list(data.get("githubRepos", data.get("github_repos"))))
        raw_npm = list(_clean_string_list(data.get("npmPackages", data.get("npm_packages"))))
        raw_pypi = list(_clean_string_list(data.get("pypiPackages", data.get("pypi_packages"))))

        combined_inputs: List[str] = []
        combined_inputs.extend(raw_targets)
        combined_inputs.extend(raw_gh)
        combined_inputs.extend(f"npm:{p}" if not p.lower().startswith("npm:") else p for p in raw_npm)
        combined_inputs.extend(f"pypi:{p}" if not p.lower().startswith("pypi:") else p for p in raw_pypi)

        if not combined_inputs:
            combined_inputs = list(DEFAULT_TARGETS)

        parsed_targets: List[TargetSpec] = []
        seen_keys = set()
        for item in combined_inputs:
            spec = parse_target_spec(item)
            if spec is None:
                continue
            if spec.dedup_key not in seen_keys:
                seen_keys.add(spec.dedup_key)
                parsed_targets.append(spec)

        sort_by = str(data.get("sortBy", data.get("sort_by", "overall_desc")) or "overall_desc").strip().lower()
        if sort_by not in SUPPORTED_SORT_MODES:
            sort_by = "overall_desc"

        def _bool(camel: str, snake: str, default: bool) -> bool:
            val = data.get(camel, data.get(snake, default))
            if isinstance(val, str):
                return val.strip().lower() not in ("0", "false", "no", "off")
            return bool(val)

        def _int(camel: str, snake: str, default: int, lo: int, hi: int) -> int:
            raw_v = data.get(camel, data.get(snake, default))
            try:
                v = int(raw_v) if raw_v is not None else default
            except (TypeError, ValueError):
                v = default
            return max(lo, min(hi, v))

        max_budget_usd = parse_optional_budget_usd(
            data.get("maxBudgetUsd", data.get("max_budget_usd"))
        )
        if max_budget_usd is None:
            cents = data.get("maxBudgetCents", data.get("max_budget_cents"))
            if cents is not None:
                try:
                    c_val = float(cents)
                    if math.isfinite(c_val) and c_val > 0:
                        max_budget_usd = round(c_val / 100.0, 6)
                except (TypeError, ValueError):
                    pass
        if max_budget_usd is None:
            max_budget_usd = parse_optional_budget_usd(env_max_charge_usd)

        ua = sanitize_user_agent(
            data.get("userAgent", data.get("user_agent")) or env_user_agent
        )

        return cls(
            targets=tuple(parsed_targets),
            include_commit_activity=_bool("includeCommitActivity", "include_commit_activity", True),
            include_community_profile=_bool("includeCommunityProfile", "include_community_profile", True),
            include_contributors=_bool("includeContributors", "include_contributors", True),
            include_deps_dev=_bool("includeDepsDev", "include_deps_dev", True),
            include_package_downloads=_bool("includePackageDownloads", "include_package_downloads", True),
            sort_by=sort_by,
            min_health_score=_int("minHealthScore", "min_health_score", 0, 0, 100),
            max_repos=_int("maxRepos", "max_repos", 10, 1, 25),
            user_agent=ua,
            max_budget_usd=max_budget_usd,
        )


@dataclass
class OssAdoptionSignal:
    """Zero-PII scored OSS adoption, release cadence, bus-factor, and maintainer signal."""

    repo: str
    repo_url: str
    ecosystem: str
    package_name: str
    package_spec: str
    package_url: str
    description: str
    homepage_url: str
    primary_language: str
    license_spdx: str
    topics: List[str]
    archived: bool
    disabled: bool

    # Core 0-100 Pillar Scores
    overall_score: float
    health_grade: str
    traction_tier: str
    adoption_velocity_score: float
    release_cadence_score: float
    bus_factor_score: float
    maintainer_responsiveness_score: float
    score_breakdown: Dict[str, Any]
    risk_flags: List[str]

    # GitHub Telemetry
    stars: int
    forks: int
    subscribers: int
    open_issues_count: int
    pushed_at: str
    days_since_push: Optional[int]

    # Release & Commit Cadence Telemetry
    latest_release_tag: str
    latest_release_published_at: str
    days_since_latest_release: Optional[int]
    releases_last_90d: int
    releases_last_365d: int
    commits_last_4w: int
    commits_last_12w: int
    commits_last_52w: int
    commit_activity_status: str

    # Bus Factor & Community Profile Telemetry (Zero-PII)
    human_contributors_sampled: int
    bot_contributors_sampled: int
    top_contributor_logins: List[str]
    top1_contributor_share_pct: Optional[float]
    community_health_percentage: Optional[int]
    has_readme: Optional[bool]
    has_license_file: Optional[bool]
    has_contributing_file: Optional[bool]
    has_code_of_conduct: Optional[bool]

    # Package Downloads Telemetry (npm / PyPI)
    downloads_last_day: Optional[int]
    downloads_last_7d: Optional[int]
    downloads_last_30d: Optional[int]
    downloads_weekly_run_rate_ratio: Optional[float]
    downloads_source: str

    # deps.dev v3alpha & OpenSSF Scorecard Telemetry
    deps_dev_version_count: int
    deps_dev_latest_version: str
    openssf_scorecard_overall: Optional[float]
    openssf_scorecard_date: str
    openssf_scorecard_checks: Dict[str, float]
    advisory_count: int

    # Data completeness & provenance
    sources_queried: List[str]
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
