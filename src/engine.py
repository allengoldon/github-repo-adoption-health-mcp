"""Core orchestration engine for GitHub, npm, PyPI & deps.dev OSS Adoption & Health Radar."""

from __future__ import annotations

import datetime as dt
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from src import __version__
from src.billing import (
    EVENT_ACTOR_START,
    EVENT_ADOPTION_SIGNAL_EMITTED,
    EVENT_PACKAGE_DOWNLOADS_LOOKUP,
    EVENT_REPO_TELEMETRY_QUERY,
    BillingLedger,
)
from src.fetcher import (
    FetchError,
    HttpNotFoundError,
    RateLimitError,
    SafeHttpFetcher,
)
from src.models import (
    OssAdoptionSignal,
    RadarConfig,
    TargetSpec,
    extract_github_repo_from_url,
    normalize_package_spec,
    parse_target_spec,
    scrub_pii_text,
    strip_pii_fields,
)
from src.scoring import (
    compute_overall_health,
    score_adoption_velocity,
    score_bus_factor_resilience,
    score_maintainer_responsiveness,
    score_release_cadence,
)


def _utc_now(now_fn: Optional[Callable[[], dt.datetime]] = None) -> dt.datetime:
    if now_fn is not None:
        val = now_fn()
        return val if val.tzinfo is not None else val.replace(tzinfo=dt.timezone.utc)
    return dt.datetime.now(dt.timezone.utc)


def _parse_iso_dt(raw: Any) -> Optional[dt.datetime]:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _days_since(iso_text: Any, now: dt.datetime) -> Optional[int]:
    parsed = _parse_iso_dt(iso_text)
    if parsed is None:
        return None
    delta = now - parsed
    return max(0, int(delta.total_seconds() // 86400))


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val) if val is not None else default
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any) -> Optional[float]:
    try:
        return float(val) if val is not None else None
    except (TypeError, ValueError):
        return None


@dataclass
class RadarRunResult:
    """Complete structured output from an OSS Adoption & Health Radar run."""

    run_timestamp: str
    total_targets_requested: int
    total_evaluated: int
    total_returned: int
    github_rate_limited: bool
    warnings: List[str]
    signals: List[OssAdoptionSignal]
    billing: Dict[str, Any]
    markdown_brief: str

    def to_summary_dict(self) -> Dict[str, Any]:
        avg_overall = (
            round(
                sum(s.overall_score for s in self.signals) / len(self.signals), 1
            )
            if self.signals
            else 0.0
        )
        total_30d_dl = sum((s.downloads_last_30d or 0) for s in self.signals)
        return {
            "server": "github-repo-adoption-health-mcp",
            "version": __version__,
            "run_timestamp": self.run_timestamp,
            "total_targets_requested": self.total_targets_requested,
            "total_evaluated": self.total_evaluated,
            "total_returned": self.total_returned,
            "average_overall_score": avg_overall,
            "combined_30d_package_downloads": total_30d_dl,
            "github_rate_limited": self.github_rate_limited,
            "warnings": list(self.warnings),
            "billing": self.billing,
            "signals": [s.to_dict() for s in self.signals],
        }


class RadarEngine:
    """Fetches official GitHub, npm, PyPI & deps.dev telemetry and computes 0-100 OSS scores."""

    def __init__(
        self,
        fetcher: Optional[SafeHttpFetcher] = None,
        now_fn: Optional[Callable[[], dt.datetime]] = None,
    ) -> None:
        self._fetcher = fetcher
        self._now_fn = now_fn

    def _get_fetcher(self, user_agent: str) -> SafeHttpFetcher:
        if self._fetcher is not None:
            return self._fetcher
        return SafeHttpFetcher(user_agent=user_agent)

    def _resolve_repo_from_package(
        self,
        fetcher: SafeHttpFetcher,
        ecosystem: str,
        package_name: str,
        sources_queried: List[str],
        warnings: List[str],
    ) -> Tuple[str, str]:
        """Resolve GitHub owner/repo and homepage from npm/PyPI/deps.dev metadata."""
        repo = ""
        homepage = ""
        if ecosystem == "npm":
            encoded = urllib.parse.quote(package_name, safe="@/")
            url = f"https://registry.npmjs.org/{encoded}"
            try:
                meta = fetcher.get_json(url)
                sources_queried.append("registry.npmjs.org")
                if isinstance(meta, dict):
                    homepage = scrub_pii_text(meta.get("homepage") or "", max_len=300)
                    repo_obj = meta.get("repository")
                    if isinstance(repo_obj, dict):
                        repo = extract_github_repo_from_url(str(repo_obj.get("url") or ""))
                    elif isinstance(repo_obj, str):
                        repo = extract_github_repo_from_url(repo_obj)
                    if not repo and homepage:
                        repo = extract_github_repo_from_url(homepage)
            except HttpNotFoundError:
                warnings.append(f"npm package '{package_name}' not found on registry.npmjs.org.")
            except FetchError as exc:
                warnings.append(f"registry.npmjs.org lookup warning for '{package_name}': {exc}")

        elif ecosystem == "pypi":
            encoded = urllib.parse.quote(package_name, safe="")
            url = f"https://pypi.org/pypi/{encoded}/json"
            try:
                meta = fetcher.get_json(url)
                sources_queried.append("pypi.org")
                if isinstance(meta, dict):
                    info = meta.get("info") if isinstance(meta.get("info"), dict) else {}
                    homepage = scrub_pii_text(info.get("home_page") or "", max_len=300)
                    project_urls = info.get("project_urls") or {}
                    candidates: List[str] = []
                    if isinstance(project_urls, dict):
                        for label in ("Source", "Source Code", "Repository", "GitHub", "Homepage", "Code"):
                            if label in project_urls and project_urls[label]:
                                candidates.append(str(project_urls[label]))
                        for val in project_urls.values():
                            if val:
                                candidates.append(str(val))
                    if homepage:
                        candidates.append(homepage)
                    for cand in candidates:
                        found = extract_github_repo_from_url(cand)
                        if found:
                            repo = found
                            break
            except HttpNotFoundError:
                warnings.append(f"PyPI package '{package_name}' not found on pypi.org.")
            except FetchError as exc:
                warnings.append(f"pypi.org lookup warning for '{package_name}': {exc}")

        return repo, homepage

    def _fetch_package_downloads(
        self,
        fetcher: SafeHttpFetcher,
        ecosystem: str,
        package_name: str,
        sources_queried: List[str],
        warnings: List[str],
    ) -> Tuple[Optional[int], Optional[int], Optional[int], str]:
        """Query api.npmjs.org or pypistats.org for 1d/7d/30d download counts."""
        if not package_name or ecosystem not in ("npm", "pypi"):
            return None, None, None, ""

        if ecosystem == "npm":
            encoded = urllib.parse.quote(package_name, safe="@/")
            dl_7d: Optional[int] = None
            dl_30d: Optional[int] = None
            for period in ("last-week", "last-month"):
                url = f"https://api.npmjs.org/downloads/point/{period}/{encoded}"
                try:
                    data = fetcher.get_json(url)
                    if "api.npmjs.org" not in sources_queried:
                        sources_queried.append("api.npmjs.org")
                    if isinstance(data, dict) and data.get("downloads") is not None:
                        val = _safe_int(data.get("downloads"))
                        if period == "last-week":
                            dl_7d = val
                        else:
                            dl_30d = val
                except HttpNotFoundError:
                    return None, None, None, ""
                except FetchError as exc:
                    warnings.append(f"api.npmjs.org warning for '{package_name}' ({period}): {exc}")
            if dl_7d is not None or dl_30d is not None:
                return None, dl_7d, dl_30d, "api.npmjs.org"
            return None, None, None, ""

        # PyPI via pypistats.org
        encoded = urllib.parse.quote(package_name, safe="")
        url = f"https://pypistats.org/api/packages/{encoded}/recent"
        try:
            payload = fetcher.get_json(url)
            if "pypistats.org" not in sources_queried:
                sources_queried.append("pypistats.org")
            if isinstance(payload, dict):
                data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
                dl_1d = _safe_int(data.get("last_day")) if data.get("last_day") is not None else None
                dl_7d = _safe_int(data.get("last_week")) if data.get("last_week") is not None else None
                dl_30d = _safe_int(data.get("last_month")) if data.get("last_month") is not None else None
                return dl_1d, dl_7d, dl_30d, "pypistats.org"
        except HttpNotFoundError:
            return None, None, None, ""
        except FetchError as exc:
            warnings.append(f"pypistats.org warning for '{package_name}': {exc}")
        return None, None, None, ""

    def _fetch_deps_dev(
        self,
        fetcher: SafeHttpFetcher,
        github_repo: str,
        ecosystem: str,
        package_name: str,
        sources_queried: List[str],
        warnings: List[str],
    ) -> Tuple[int, str, Optional[float], str, Dict[str, float], int, str]:
        """Fetch deps.dev v3alpha project OpenSSF Scorecard and package version count."""
        version_count = 0
        latest_version = ""
        scorecard_overall: Optional[float] = None
        scorecard_date = ""
        scorecard_checks: Dict[str, float] = {}
        advisory_count = 0
        discovered_repo = github_repo

        if ecosystem in ("npm", "pypi") and package_name:
            sys_name = ecosystem.lower()
            encoded_pkg = urllib.parse.quote(package_name, safe="")
            pkg_url = f"https://api.deps.dev/v3alpha/systems/{sys_name}/packages/{encoded_pkg}"
            try:
                pkg_data = fetcher.get_json(pkg_url)
                if "api.deps.dev" not in sources_queried:
                    sources_queried.append("api.deps.dev")
                if isinstance(pkg_data, dict):
                    versions = pkg_data.get("versions") or []
                    if isinstance(versions, list):
                        version_count = len(versions)
                        for v in versions:
                            if isinstance(v, dict) and v.get("isDefault"):
                                latest_version = str(
                                    (v.get("versionKey") or {}).get("version") or ""
                                )
                                break
                        if not latest_version and versions:
                            last = versions[-1]
                            if isinstance(last, dict):
                                latest_version = str(
                                    (last.get("versionKey") or {}).get("version") or ""
                                )
                if latest_version:
                    enc_ver = urllib.parse.quote(latest_version, safe="")
                    ver_url = (
                        f"https://api.deps.dev/v3alpha/systems/{sys_name}/packages/"
                        f"{encoded_pkg}/versions/{enc_ver}"
                    )
                    try:
                        ver_data = fetcher.get_json(ver_url)
                        if isinstance(ver_data, dict):
                            advs = ver_data.get("advisoryKeys") or []
                            if isinstance(advs, list):
                                advisory_count = len(advs)
                            if not discovered_repo:
                                for rel in ver_data.get("relatedProjects") or []:
                                    if isinstance(rel, dict):
                                        pid = str((rel.get("projectKey") or {}).get("id") or "")
                                        cand = extract_github_repo_from_url(pid)
                                        if cand:
                                            discovered_repo = cand
                                            break
                    except FetchError:
                        pass
            except HttpNotFoundError:
                pass
            except FetchError as exc:
                warnings.append(f"api.deps.dev package warning for '{package_name}': {exc}")

        if discovered_repo:
            proj_id = urllib.parse.quote(f"github.com/{discovered_repo}", safe="")
            proj_url = f"https://api.deps.dev/v3alpha/projects/{proj_id}"
            try:
                proj_data = fetcher.get_json(proj_url)
                if "api.deps.dev" not in sources_queried:
                    sources_queried.append("api.deps.dev")
                if isinstance(proj_data, dict):
                    sc = proj_data.get("scorecard")
                    if isinstance(sc, dict):
                        scorecard_overall = _safe_float(sc.get("overallScore"))
                        scorecard_date = str(sc.get("date") or "")[:10]
                        for chk in sc.get("checks") or []:
                            if isinstance(chk, dict) and chk.get("name"):
                                sc_val = _safe_float(chk.get("score"))
                                if sc_val is not None:
                                    scorecard_checks[str(chk["name"])] = sc_val
            except HttpNotFoundError:
                pass
            except FetchError as exc:
                warnings.append(f"api.deps.dev project warning for '{discovered_repo}': {exc}")

        return (
            version_count,
            latest_version,
            scorecard_overall,
            scorecard_date,
            scorecard_checks,
            advisory_count,
            discovered_repo,
        )

    def _evaluate_target(
        self,
        spec: TargetSpec,
        config: RadarConfig,
        fetcher: SafeHttpFetcher,
        ledger: BillingLedger,
        now: dt.datetime,
        github_rate_limited_state: Dict[str, bool],
    ) -> Optional[OssAdoptionSignal]:
        sources_queried: List[str] = []
        warnings: List[str] = []
        github_repo = spec.github_repo
        ecosystem = spec.ecosystem
        package_name = spec.package_name
        homepage_url = ""

        # Step 1: If package-only target, resolve its GitHub repo from registry metadata
        if not github_repo and ecosystem and package_name:
            resolved_repo, resolved_home = self._resolve_repo_from_package(
                fetcher, ecosystem, package_name, sources_queried, warnings
            )
            github_repo = resolved_repo
            homepage_url = resolved_home

        # Step 2: Check budget & fetch GitHub + deps.dev repo telemetry
        if not ledger.charge(EVENT_REPO_TELEMETRY_QUERY, 1):
            return None

        repo_data: Dict[str, Any] = {}
        releases_data: List[Dict[str, Any]] = []
        commit_activity_data: List[Dict[str, Any]] = []
        commit_activity_status = "skipped"
        community_data: Dict[str, Any] = {}
        contributors_data: List[Dict[str, Any]] = []
        repo_rate_limited = github_rate_limited_state["limited"]

        if github_repo and not github_rate_limited_state["limited"]:
            base_gh = f"https://api.github.com/repos/{github_repo}"
            try:
                res = fetcher.get_json_with_meta(base_gh)
                sources_queried.append("api.github.com/repos")
                if isinstance(res.data, dict):
                    repo_data = strip_pii_fields(res.data)
                if res.rate_limit_remaining == 0:
                    github_rate_limited_state["limited"] = True
            except RateLimitError as exc:
                github_rate_limited_state["limited"] = True
                repo_rate_limited = True
                warnings.append(f"GitHub rate limit reached for {github_repo}: {exc}")
            except HttpNotFoundError:
                warnings.append(f"GitHub repository '{github_repo}' not found (404).")
            except FetchError as exc:
                warnings.append(f"GitHub repo fetch error for '{github_repo}': {exc}")

            if repo_data and not github_rate_limited_state["limited"]:
                # Releases
                try:
                    rel_res = fetcher.get_json_with_meta(f"{base_gh}/releases?per_page=15")
                    sources_queried.append("api.github.com/releases")
                    if isinstance(rel_res.data, list):
                        releases_data = [
                            strip_pii_fields(r)
                            for r in rel_res.data
                            if isinstance(r, dict)
                        ]
                    if rel_res.rate_limit_remaining == 0:
                        github_rate_limited_state["limited"] = True
                except RateLimitError as exc:
                    github_rate_limited_state["limited"] = True
                    repo_rate_limited = True
                    warnings.append(f"GitHub releases rate limit for {github_repo}: {exc}")
                except FetchError as exc:
                    warnings.append(f"GitHub releases warning for {github_repo}: {exc}")

            if repo_data and config.include_commit_activity and not github_rate_limited_state["limited"]:
                try:
                    act_res = fetcher.get_json_with_meta(f"{base_gh}/stats/commit_activity")
                    sources_queried.append("api.github.com/stats/commit_activity")
                    if act_res.status == 202:
                        commit_activity_status = "computing_202"
                    elif isinstance(act_res.data, list):
                        commit_activity_data = [
                            w for w in act_res.data if isinstance(w, dict)
                        ]
                        commit_activity_status = "ok"
                    else:
                        commit_activity_status = "empty"
                    if act_res.rate_limit_remaining == 0:
                        github_rate_limited_state["limited"] = True
                except RateLimitError as exc:
                    github_rate_limited_state["limited"] = True
                    repo_rate_limited = True
                    commit_activity_status = "rate_limited"
                    warnings.append(f"GitHub commit_activity rate limit for {github_repo}: {exc}")
                except FetchError as exc:
                    commit_activity_status = "unavailable"
                    warnings.append(f"GitHub commit_activity warning for {github_repo}: {exc}")

            if repo_data and config.include_community_profile and not github_rate_limited_state["limited"]:
                try:
                    comm_res = fetcher.get_json_with_meta(f"{base_gh}/community/profile")
                    sources_queried.append("api.github.com/community/profile")
                    if isinstance(comm_res.data, dict):
                        community_data = strip_pii_fields(comm_res.data)
                    if comm_res.rate_limit_remaining == 0:
                        github_rate_limited_state["limited"] = True
                except RateLimitError as exc:
                    github_rate_limited_state["limited"] = True
                    repo_rate_limited = True
                    warnings.append(f"GitHub community/profile rate limit for {github_repo}: {exc}")
                except HttpNotFoundError:
                    pass
                except FetchError as exc:
                    warnings.append(f"GitHub community/profile warning for {github_repo}: {exc}")

            if repo_data and config.include_contributors and not github_rate_limited_state["limited"]:
                try:
                    contrib_res = fetcher.get_json_with_meta(f"{base_gh}/contributors?per_page=15")
                    sources_queried.append("api.github.com/contributors")
                    if isinstance(contrib_res.data, list):
                        contributors_data = [
                            c for c in contrib_res.data if isinstance(c, dict)
                        ]
                    if contrib_res.rate_limit_remaining == 0:
                        github_rate_limited_state["limited"] = True
                except RateLimitError as exc:
                    github_rate_limited_state["limited"] = True
                    repo_rate_limited = True
                    warnings.append(f"GitHub contributors rate limit for {github_repo}: {exc}")
                except FetchError as exc:
                    warnings.append(f"GitHub contributors warning for {github_repo}: {exc}")

        # Infer ecosystem + package from GitHub language if not explicitly paired
        primary_language = str(repo_data.get("language") or "")
        if not package_name and github_repo:
            repo_short = github_repo.split("/", 1)[1]
            lang_lower = primary_language.lower()
            if lang_lower == "python":
                ecosystem = "pypi"
                package_name = normalize_package_spec("pypi", repo_short)
            elif lang_lower in ("javascript", "typescript"):
                ecosystem = "npm"
                package_name = normalize_package_spec("npm", repo_short)

        # Step 3: Package downloads lookup (npm / PyPI)
        dl_1d: Optional[int] = None
        dl_7d: Optional[int] = None
        dl_30d: Optional[int] = None
        downloads_source = ""
        if config.include_package_downloads and ecosystem in ("npm", "pypi") and package_name:
            if ledger.can_afford(EVENT_PACKAGE_DOWNLOADS_LOOKUP, 1):
                dl_1d, dl_7d, dl_30d, downloads_source = self._fetch_package_downloads(
                    fetcher, ecosystem, package_name, sources_queried, warnings
                )
                if downloads_source:
                    ledger.charge(EVENT_PACKAGE_DOWNLOADS_LOOKUP, 1)
            else:
                warnings.append("PPE budget cap prevented package downloads lookup.")

        # Step 4: deps.dev v3alpha project & package telemetry
        deps_ver_count = 0
        deps_latest_ver = ""
        sc_overall: Optional[float] = None
        sc_date = ""
        sc_checks: Dict[str, float] = {}
        advisory_count = 0
        if config.include_deps_dev:
            (
                deps_ver_count,
                deps_latest_ver,
                sc_overall,
                sc_date,
                sc_checks,
                advisory_count,
                discovered_repo,
            ) = self._fetch_deps_dev(
                fetcher,
                github_repo,
                ecosystem,
                package_name,
                sources_queried,
                warnings,
            )
            if not github_repo and discovered_repo:
                github_repo = discovered_repo

        # Extract normalized GitHub telemetry
        stars = _safe_int(repo_data.get("stargazers_count"))
        forks = _safe_int(repo_data.get("forks_count"))
        subscribers = _safe_int(repo_data.get("subscribers_count"))
        open_issues = _safe_int(repo_data.get("open_issues_count"))
        pushed_at = str(repo_data.get("pushed_at") or "")
        days_since_push = _days_since(pushed_at, now)
        archived = bool(repo_data.get("archived", False))
        disabled = bool(repo_data.get("disabled", False))

        lic_obj = repo_data.get("license")
        license_spdx = ""
        if isinstance(lic_obj, dict):
            license_spdx = str(lic_obj.get("spdx_id") or lic_obj.get("name") or "")

        description = scrub_pii_text(repo_data.get("description") or "", max_len=400)
        if not homepage_url:
            homepage_url = scrub_pii_text(repo_data.get("homepage") or "", max_len=300)
        topics = [
            scrub_pii_text(t, max_len=60)
            for t in (repo_data.get("topics") or [])[:12]
            if str(t).strip()
        ]

        # Extract release cadence metrics
        valid_releases = [
            r for r in releases_data if not r.get("draft", False)
        ]
        latest_rel = valid_releases[0] if valid_releases else {}
        latest_release_tag = scrub_pii_text(latest_rel.get("tag_name") or "", max_len=80)
        latest_release_published_at = str(
            latest_rel.get("published_at") or latest_rel.get("created_at") or ""
        )
        days_since_latest_release = _days_since(latest_release_published_at, now)

        releases_90d = 0
        releases_365d = 0
        for rel in valid_releases:
            age_d = _days_since(rel.get("published_at") or rel.get("created_at"), now)
            if age_d is not None:
                if age_d <= 90:
                    releases_90d += 1
                if age_d <= 365:
                    releases_365d += 1

        # Extract commit activity (last 4w, 12w, 52w)
        weekly_totals = [
            _safe_int(w.get("total"))
            for w in commit_activity_data
            if isinstance(w, dict)
        ]
        commits_52w = sum(weekly_totals)
        commits_12w = sum(weekly_totals[-12:]) if weekly_totals else 0
        commits_4w = sum(weekly_totals[-4:]) if weekly_totals else 0

        # Extract Zero-PII contributors (public GitHub handle + count only, bots separated)
        human_contribs: List[Tuple[str, int]] = []
        bot_count = 0
        for c in contributors_data:
            login = str(c.get("login") or "").strip()
            ctype = str(c.get("type") or "").strip()
            cnt = _safe_int(c.get("contributions"))
            if ctype.lower() == "bot" or login.lower().endswith("[bot]"):
                bot_count += 1
                continue
            if login:
                human_contribs.append((login, cnt))

        human_sampled = len(human_contribs)
        total_human_commits = sum(cnt for _, cnt in human_contribs)
        top1_share: Optional[float] = None
        if human_contribs and total_human_commits > 0:
            top1_share = round((human_contribs[0][1] / total_human_commits) * 100.0, 1)
        top_logins = [login for login, _ in human_contribs[:5]]

        # Extract community profile
        comm_health_pct: Optional[int] = (
            _safe_int(community_data.get("health_percentage"))
            if community_data.get("health_percentage") is not None
            else None
        )
        files_obj = community_data.get("files") if isinstance(community_data.get("files"), dict) else {}
        has_readme: Optional[bool] = ("readme" in files_obj and files_obj.get("readme") is not None) if files_obj else None
        has_license_file: Optional[bool] = ("license" in files_obj and files_obj.get("license") is not None) if files_obj else None
        has_contributing: Optional[bool] = ("contributing" in files_obj and files_obj.get("contributing") is not None) if files_obj else None
        has_coc: Optional[bool] = ("code_of_conduct" in files_obj and files_obj.get("code_of_conduct") is not None) if files_obj else None

        # Compute 4 pillar scores
        adoption_score, adoption_bd = score_adoption_velocity(
            stars=stars,
            forks=forks,
            subscribers=subscribers,
            downloads_7d=dl_7d,
            downloads_30d=dl_30d,
            deps_dev_version_count=deps_ver_count,
        )
        cadence_score, cadence_bd = score_release_cadence(
            days_since_latest_release=days_since_latest_release,
            releases_last_90d=releases_90d,
            releases_last_365d=releases_365d,
            commits_last_4w=commits_4w,
            commits_last_12w=commits_12w,
            commits_last_52w=commits_52w,
            days_since_push=days_since_push,
        )
        bus_score, bus_bd = score_bus_factor_resilience(
            human_contributors_sampled=human_sampled,
            top1_contributor_share_pct=top1_share,
            community_health_percentage=comm_health_pct,
            has_contributing_file=has_contributing,
            has_code_of_conduct=has_coc,
            has_license_file=has_license_file,
            openssf_code_review_score=sc_checks.get("Code-Review"),
        )
        maint_score, maint_bd = score_maintainer_responsiveness(
            days_since_push=days_since_push,
            days_since_latest_release=days_since_latest_release,
            open_issues_count=open_issues,
            stars=stars,
            archived=archived,
            disabled=disabled,
            community_health_percentage=comm_health_pct,
            openssf_maintained_score=sc_checks.get("Maintained"),
            openssf_security_policy_score=sc_checks.get("Security-Policy"),
            has_readme=has_readme,
        )

        overall, grade, tier, risk_flags = compute_overall_health(
            adoption_velocity_score=adoption_score,
            release_cadence_score=cadence_score,
            bus_factor_score=bus_score,
            maintainer_responsiveness_score=maint_score,
            archived=archived,
            disabled=disabled,
            human_contributors_sampled=human_sampled,
            top1_contributor_share_pct=top1_share,
            days_since_latest_release=days_since_latest_release,
            days_since_push=days_since_push,
            commits_last_4w=commits_4w,
            commit_activity_status=commit_activity_status,
            license_spdx=license_spdx,
            community_health_percentage=comm_health_pct,
            rate_limited=repo_rate_limited,
        )

        pkg_url = ""
        if ecosystem == "npm" and package_name:
            pkg_url = f"https://www.npmjs.com/package/{package_name}"
        elif ecosystem == "pypi" and package_name:
            pkg_url = f"https://pypi.org/project/{package_name}/"

        repo_url = f"https://github.com/{github_repo}" if github_repo else ""
        pkg_spec = f"{ecosystem}:{package_name}" if ecosystem and package_name else ""

        return OssAdoptionSignal(
            repo=github_repo or spec.display_name,
            repo_url=repo_url,
            ecosystem=ecosystem,
            package_name=package_name,
            package_spec=pkg_spec,
            package_url=pkg_url,
            description=description,
            homepage_url=homepage_url,
            primary_language=primary_language,
            license_spdx=license_spdx,
            topics=topics,
            archived=archived,
            disabled=disabled,
            overall_score=overall,
            health_grade=grade,
            traction_tier=tier,
            adoption_velocity_score=adoption_score,
            release_cadence_score=cadence_score,
            bus_factor_score=bus_score,
            maintainer_responsiveness_score=maint_score,
            score_breakdown={
                "adoption_velocity": adoption_bd,
                "release_cadence": cadence_bd,
                "bus_factor_resilience": bus_bd,
                "maintainer_responsiveness": maint_bd,
            },
            risk_flags=risk_flags,
            stars=stars,
            forks=forks,
            subscribers=subscribers,
            open_issues_count=open_issues,
            pushed_at=pushed_at,
            days_since_push=days_since_push,
            latest_release_tag=latest_release_tag,
            latest_release_published_at=latest_release_published_at,
            days_since_latest_release=days_since_latest_release,
            releases_last_90d=releases_90d,
            releases_last_365d=releases_365d,
            commits_last_4w=commits_4w,
            commits_last_12w=commits_12w,
            commits_last_52w=commits_52w,
            commit_activity_status=commit_activity_status,
            human_contributors_sampled=human_sampled,
            bot_contributors_sampled=bot_count,
            top_contributor_logins=top_logins,
            top1_contributor_share_pct=top1_share,
            community_health_percentage=comm_health_pct,
            has_readme=has_readme,
            has_license_file=has_license_file,
            has_contributing_file=has_contributing,
            has_code_of_conduct=has_coc,
            downloads_last_day=dl_1d,
            downloads_last_7d=dl_7d,
            downloads_last_30d=dl_30d,
            downloads_weekly_run_rate_ratio=adoption_bd.get("weekly_run_rate_ratio"),
            downloads_source=downloads_source,
            deps_dev_version_count=deps_ver_count,
            deps_dev_latest_version=deps_latest_ver,
            openssf_scorecard_overall=sc_overall,
            openssf_scorecard_date=sc_date,
            openssf_scorecard_checks=sc_checks,
            advisory_count=advisory_count,
            sources_queried=sources_queried,
            warnings=warnings,
        )

    @staticmethod
    def _sort_signals(signals: List[OssAdoptionSignal], sort_by: str) -> List[OssAdoptionSignal]:
        if sort_by == "adoption_desc":
            return sorted(signals, key=lambda s: (-s.adoption_velocity_score, -s.overall_score, s.repo))
        if sort_by == "cadence_desc":
            return sorted(signals, key=lambda s: (-s.release_cadence_score, -s.overall_score, s.repo))
        if sort_by == "bus_factor_asc":
            return sorted(signals, key=lambda s: (s.bus_factor_score, s.overall_score, s.repo))
        if sort_by == "stars_desc":
            return sorted(signals, key=lambda s: (-s.stars, -s.overall_score, s.repo))
        return sorted(signals, key=lambda s: (-s.overall_score, -s.adoption_velocity_score, s.repo))

    def render_markdown_brief(
        self,
        *,
        run_timestamp: str,
        signals: List[OssAdoptionSignal],
        billing: Dict[str, Any],
        github_rate_limited: bool,
        warnings: List[str],
    ) -> str:
        """Render OSS_ADOPTION_BRIEF.md executive Markdown intelligence brief."""
        lines: List[str] = [
            "# OSS Adoption & Health Traction Brief (`OSS_ADOPTION_BRIEF.md`)",
            "",
            f"- **Generated (UTC):** `{run_timestamp}`",
            f"- **Repositories / Packages Evaluated:** `{len(signals)}`",
            f"- **GitHub Rate-Limit Status:** `{'RATE_LIMITED_PARTIAL' if github_rate_limited else 'OK'}`",
            f"- **PPE Billing Total:** `${billing.get('total_usd', 0.0):.4f} USD`",
            "",
        ]

        if not signals:
            lines.append("No repositories met the configured health/budget criteria.")
            return "\n".join(lines) + "\n"

        avg_overall = round(sum(s.overall_score for s in signals) / len(signals), 1)
        avg_adoption = round(sum(s.adoption_velocity_score for s in signals) / len(signals), 1)
        avg_cadence = round(sum(s.release_cadence_score for s in signals) / len(signals), 1)
        avg_bus = round(sum(s.bus_factor_score for s in signals) / len(signals), 1)
        avg_maint = round(sum(s.maintainer_responsiveness_score for s in signals) / len(signals), 1)

        lines.extend(
            [
                "## Portfolio Summary",
                "",
                f"- **Mean Overall Health:** `{avg_overall}/100`",
                f"- **Mean Pillar Scores:** Adoption `{avg_adoption}` | Release Cadence `{avg_cadence}` | Bus-Factor `{avg_bus}` | Maintainer `{avg_maint}`",
                "",
                "## OSS Traction & Health Matrix",
                "",
                "| Repository | Package | Overall | Grade | Tier | Adoption | Cadence | Bus Factor | Maintainer | Stars | 30d Downloads | Latest Release |",
                "| --- | --- | ---: | :---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )

        for sig in signals:
            dl_30_str = f"{sig.downloads_last_30d:,}" if sig.downloads_last_30d is not None else "N/A"
            pkg_label = sig.package_spec or "-"
            rel_label = sig.latest_release_tag or "-"
            lines.append(
                f"| `{sig.repo}` | `{pkg_label}` | **{sig.overall_score}** | `{sig.health_grade}` | `{sig.traction_tier}` | "
                f"{sig.adoption_velocity_score} | {sig.release_cadence_score} | {sig.bus_factor_score} | "
                f"{sig.maintainer_responsiveness_score} | {sig.stars:,} | {dl_30_str} | `{rel_label}` |"
            )

        lines.extend(["", "## Repository Deep-Dive Cards", ""])
        for sig in signals:
            lines.append(f"### {sig.repo} — `{sig.overall_score}/100` (`{sig.health_grade}` · `{sig.traction_tier}`)")
            lines.append("")
            if sig.description:
                lines.append(f"> {sig.description}")
                lines.append("")
            lines.append(
                f"- **Links:** {sig.repo_url or 'N/A'}"
                + (f" · Package: {sig.package_url}" if sig.package_url else "")
            )
            lines.append(
                f"- **Adoption Velocity (`{sig.adoption_velocity_score}/100`):** "
                f"Stars `{sig.stars:,}` · Forks `{sig.forks:,}` · "
                f"7d Downloads `{f'{sig.downloads_last_7d:,}' if sig.downloads_last_7d is not None else 'N/A'}` · "
                f"30d Downloads `{f'{sig.downloads_last_30d:,}' if sig.downloads_last_30d is not None else 'N/A'}`"
            )
            lines.append(
                f"- **Release Cadence (`{sig.release_cadence_score}/100`):** "
                f"Latest `{sig.latest_release_tag or 'N/A'}` ({sig.days_since_latest_release if sig.days_since_latest_release is not None else '?'}d ago) · "
                f"Releases 90d/365d `{sig.releases_last_90d}/{sig.releases_last_365d}` · "
                f"Commits 4w/52w `{sig.commits_last_4w}/{sig.commits_last_52w}` (`{sig.commit_activity_status}`)"
            )
            lines.append(
                f"- **Bus-Factor Resilience (`{sig.bus_factor_score}/100`):** "
                f"Human Contributors Sampled `{sig.human_contributors_sampled}` · "
                f"Top-1 Share `{f'{sig.top1_contributor_share_pct}%' if sig.top1_contributor_share_pct is not None else 'N/A'}` · "
                f"Community Profile `{f'{sig.community_health_percentage}%' if sig.community_health_percentage is not None else 'N/A'}`"
            )
            lines.append(
                f"- **Maintainer Responsiveness (`{sig.maintainer_responsiveness_score}/100`):** "
                f"Last Push `{sig.days_since_push if sig.days_since_push is not None else '?'}d ago` · "
                f"Open Issues `{sig.open_issues_count:,}` · "
                f"OpenSSF Scorecard `{sig.openssf_scorecard_overall if sig.openssf_scorecard_overall is not None else 'N/A'}` · "
                f"License `{sig.license_spdx or 'Unknown'}`"
            )
            if sig.risk_flags:
                lines.append(f"- **Risk Flags:** `{', '.join(sig.risk_flags)}`")
            lines.append("")

        if warnings:
            lines.extend(["## Telemetry Warnings", ""])
            for w in warnings[:20]:
                lines.append(f"- {scrub_pii_text(w, max_len=240)}")
            lines.append("")

        return "\n".join(lines)

    def run(self, config: RadarConfig) -> RadarRunResult:
        now = _utc_now(self._now_fn)
        run_timestamp = now.isoformat().replace("+00:00", "Z")
        fetcher = self._get_fetcher(config.user_agent)
        ledger = BillingLedger(max_budget_usd=config.max_budget_usd)

        warnings: List[str] = []
        raw_signals: List[OssAdoptionSignal] = []
        github_rate_limited_state = {"limited": False}

        if not ledger.charge(EVENT_ACTOR_START, 1):
            warnings.append("PPE budget too low to start run.")
            brief = self.render_markdown_brief(
                run_timestamp=run_timestamp,
                signals=[],
                billing=ledger.to_dict(),
                github_rate_limited=False,
                warnings=warnings,
            )
            return RadarRunResult(
                run_timestamp=run_timestamp,
                total_targets_requested=len(config.targets),
                total_evaluated=0,
                total_returned=0,
                github_rate_limited=False,
                warnings=warnings,
                signals=[],
                billing=ledger.to_dict(),
                markdown_brief=brief,
            )

        selected_targets = list(config.targets[: config.max_repos])
        evaluated_count = 0
        for spec in selected_targets:
            if not ledger.can_afford(EVENT_REPO_TELEMETRY_QUERY, 1):
                warnings.append("PPE budget cap reached before completing all targets.")
                break
            sig = self._evaluate_target(
                spec=spec,
                config=config,
                fetcher=fetcher,
                ledger=ledger,
                now=now,
                github_rate_limited_state=github_rate_limited_state,
            )
            if sig is None:
                break
            evaluated_count += 1
            warnings.extend(sig.warnings)
            if sig.overall_score >= config.min_health_score:
                raw_signals.append(sig)

        sorted_signals = self._sort_signals(raw_signals, config.sort_by)
        emitted_signals: List[OssAdoptionSignal] = []
        for sig in sorted_signals:
            if not ledger.charge(EVENT_ADOPTION_SIGNAL_EMITTED, 1):
                warnings.append("PPE budget cap reached while emitting adoption signals.")
                break
            emitted_signals.append(sig)

        billing_dict = ledger.to_dict()
        brief = self.render_markdown_brief(
            run_timestamp=run_timestamp,
            signals=emitted_signals,
            billing=billing_dict,
            github_rate_limited=github_rate_limited_state["limited"],
            warnings=warnings,
        )

        return RadarRunResult(
            run_timestamp=run_timestamp,
            total_targets_requested=len(config.targets),
            total_evaluated=evaluated_count,
            total_returned=len(emitted_signals),
            github_rate_limited=github_rate_limited_state["limited"],
            warnings=warnings,
            signals=emitted_signals,
            billing=billing_dict,
            markdown_brief=brief,
        )

    def lookup_repo(
        self,
        repo_or_url: str,
        npm_package: str = "",
        pypi_package: str = "",
        max_budget_usd: Optional[float] = None,
        user_agent: str = "",
    ) -> Dict[str, Any]:
        """Convenience lookup for a single repository with optional package pairing."""
        target_str = repo_or_url.strip()
        if npm_package.strip():
            target_str = f"{target_str}|npm:{npm_package.strip()}"
        elif pypi_package.strip():
            target_str = f"{target_str}|pypi:{pypi_package.strip()}"
        spec = parse_target_spec(target_str)
        if spec is None:
            raise ValueError(f"Invalid repository target: '{repo_or_url}'")
        config = RadarConfig.from_input(
            {
                "targets": [target_str],
                "maxRepos": 1,
                "maxBudgetUsd": max_budget_usd,
                "userAgent": user_agent,
            }
        )
        return self.run(config).to_summary_dict()

    def lookup_package_downloads(
        self,
        ecosystem: str,
        package_name: str,
        include_deps_dev: bool = True,
        max_budget_usd: Optional[float] = None,
        user_agent: str = "",
    ) -> Dict[str, Any]:
        """Fast download & deps.dev lookup for a single npm or PyPI package."""
        eco = ecosystem.strip().lower()
        if eco not in ("npm", "pypi"):
            raise ValueError("ecosystem must be 'npm' or 'pypi'")
        norm_pkg = normalize_package_spec(eco, package_name)
        if not norm_pkg:
            raise ValueError(f"Invalid {eco} package name: '{package_name}'")
        fetcher = self._get_fetcher(user_agent)
        ledger = BillingLedger(max_budget_usd=max_budget_usd)
        sources_queried: List[str] = []
        warnings: List[str] = []

        if not ledger.charge(EVENT_ACTOR_START, 1):
            return {"error": "Budget too low", "billing": ledger.to_dict()}

        dl_1d, dl_7d, dl_30d, dl_source = (None, None, None, "")
        if ledger.charge(EVENT_PACKAGE_DOWNLOADS_LOOKUP, 1):
            dl_1d, dl_7d, dl_30d, dl_source = self._fetch_package_downloads(
                fetcher, eco, norm_pkg, sources_queried, warnings
            )

        ver_count = 0
        latest_ver = ""
        sc_overall = None
        sc_date = ""
        sc_checks: Dict[str, float] = {}
        adv_count = 0
        repo = ""
        if include_deps_dev:
            (
                ver_count,
                latest_ver,
                sc_overall,
                sc_date,
                sc_checks,
                adv_count,
                repo,
            ) = self._fetch_deps_dev(
                fetcher, "", eco, norm_pkg, sources_queried, warnings
            )

        return {
            "ecosystem": eco,
            "package_name": norm_pkg,
            "github_repo": repo,
            "downloads_last_day": dl_1d,
            "downloads_last_7d": dl_7d,
            "downloads_last_30d": dl_30d,
            "downloads_source": dl_source,
            "deps_dev_version_count": ver_count,
            "deps_dev_latest_version": latest_ver,
            "openssf_scorecard_overall": sc_overall,
            "openssf_scorecard_date": sc_date,
            "openssf_scorecard_checks": sc_checks,
            "advisory_count": adv_count,
            "sources_queried": sources_queried,
            "warnings": warnings,
            "billing": ledger.to_dict(),
        }
