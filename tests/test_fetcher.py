"""Unit tests for DNS-pinned SSRF allowlist, 32 MiB bounded read, and rate-limit handling."""

from __future__ import annotations

import gzip
import io
import json
import unittest
import urllib.error
from email.message import Message

from src.fetcher import (
    MAX_RESPONSE_BYTES,
    FetchError,
    HttpNotFoundError,
    RateLimitError,
    SafeHttpFetcher,
    SSRFBlockedError,
    _decode_bounded_response,
    validate_and_resolve_oss_url,
)


class _FakeResponse:
    def __init__(self, url: str, body: bytes, status: int = 200, headers: dict | None = None):
        self._url = url
        self._stream = io.BytesIO(body)
        self.status = status
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def geturl(self) -> str:
        return self._url

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, handler):
        self._handler = handler

    def open(self, req, timeout: float = 10.0):
        return self._handler(req, timeout)


class FetcherSecurityTests(unittest.TestCase):
    @staticmethod
    def _public_dns(_host: str, _port: int):
        return ["140.82.114.6"]

    def test_allowlisted_official_hosts_pass(self) -> None:
        for url in (
            "https://api.github.com/repos/fastapi/fastapi",
            "https://api.npmjs.org/downloads/point/last-week/express",
            "https://registry.npmjs.org/express",
            "https://pypistats.org/api/packages/fastapi/recent",
            "https://pypi.org/pypi/fastapi/json",
            "https://api.deps.dev/v3alpha/systems/pypi/packages/fastapi",
        ):
            cleaned, host, ips = validate_and_resolve_oss_url(
                url, resolve_dns=True, dns_resolver=self._public_dns
            )
            self.assertEqual(cleaned, url)
            self.assertEqual(ips, ["140.82.114.6"])
            self.assertIn(".", host)

    def test_ssrf_blocks_non_https_non_allowlist_and_private_ips(self) -> None:
        blocked_urls = [
            "http://api.github.com/repos/fastapi/fastapi",
            "https://evil.example.com/repos/fastapi/fastapi",
            "https://127.0.0.1/repos",
            "https://169.254.169.254/latest/meta-data/",
            "https://0x7f000001/repos",
            "https://localhost/repos",
            "https://user:pass@api.github.com/repos/a/b",
            "https://api.github.com:8443/repos/a/b",
        ]
        for bad in blocked_urls:
            with self.assertRaises(SSRFBlockedError, msg=f"Should block {bad}"):
                validate_and_resolve_oss_url(
                    bad, resolve_dns=True, dns_resolver=self._public_dns
                )

        # DNS resolving to private/metadata IP must also be blocked
        for private_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):
            with self.assertRaises(SSRFBlockedError):
                validate_and_resolve_oss_url(
                    "https://api.github.com/repos/fastapi/fastapi",
                    resolve_dns=True,
                    dns_resolver=lambda _h, _p, ip=private_ip: [ip],
                )

    def test_bounded_32mib_read_and_gzip_bomb_protection(self) -> None:
        # Raw oversized response rejected
        oversized = b"{" + b"a" * (1024 + 50)
        fetcher = SafeHttpFetcher(
            max_response_bytes=1024,
            dns_resolver=self._public_dns,
            sleep_fn=lambda _s: None,
            opener_factory=lambda: _FakeOpener(
                lambda req, _t: _FakeResponse(req.full_url, oversized)
            ),
        )
        with self.assertRaises(FetchError):
            fetcher.get_json("https://api.github.com/repos/a/b")

        # Gzip bomb rejected
        bomb = gzip.compress(b"x" * 20_000)
        with self.assertRaises(FetchError):
            _decode_bounded_response(bomb, "gzip", max_bytes=2048)

        self.assertEqual(MAX_RESPONSE_BYTES, 32 * 1024 * 1024)

    def test_github_202_and_rate_limit_403_handling(self) -> None:
        fetcher_202 = SafeHttpFetcher(
            dns_resolver=self._public_dns,
            sleep_fn=lambda _s: None,
            opener_factory=lambda: _FakeOpener(
                lambda req, _t: _FakeResponse(req.full_url, b"", status=202)
            ),
        )
        res = fetcher_202.get_json_with_meta(
            "https://api.github.com/repos/a/b/stats/commit_activity"
        )
        self.assertEqual(res.status, 202)
        self.assertIsNone(res.data)

        hdrs = Message()
        hdrs["X-RateLimit-Remaining"] = "0"
        hdrs["X-RateLimit-Reset"] = "1900000000"

        def _raise_403(req, _t):
            raise urllib.error.HTTPError(
                req.full_url, 403, "rate limit exceeded", hdrs, None
            )

        fetcher_403 = SafeHttpFetcher(
            dns_resolver=self._public_dns,
            sleep_fn=lambda _s: None,
            opener_factory=lambda: _FakeOpener(_raise_403),
        )
        with self.assertRaises(RateLimitError) as ctx:
            fetcher_403.get_json_with_meta("https://api.github.com/repos/a/b")
        self.assertEqual(ctx.exception.remaining, 0)

        def _raise_404(req, _t):
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", Message(), None)

        fetcher_404 = SafeHttpFetcher(
            dns_resolver=self._public_dns,
            sleep_fn=lambda _s: None,
            opener_factory=lambda: _FakeOpener(_raise_404),
        )
        with self.assertRaises(HttpNotFoundError):
            fetcher_404.get_json("https://api.github.com/repos/a/missing")


if __name__ == "__main__":
    unittest.main()
