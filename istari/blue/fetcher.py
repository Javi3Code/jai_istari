"""Operator-granted fetcher for the Blue Wizards — stdlib only, grant-first.

``build_fetcher(grant, *, timeout, max_bytes)`` returns a callable
``(url) -> bytes`` that an operator injects into ``istari.blue.runner``. The
grant check happens BEFORE any network call:

- Any URL whose scheme is not ``http``/``https``, or whose host is not exactly
  one of the operator-granted domains, is refused with ``FetcherError`` before
  the transport is touched.
- ``timeout`` caps the time budget (passed to the transport) and ``max_bytes``
  caps the response size; a body larger than ``max_bytes`` is refused.
- Redirects are never followed: the transport runs behind a handler that
  refuses any redirect before a second request is made.
- Fetched content is returned as raw bytes only. Nothing here ever executes
  fetched content; sanitization and quoting belong to the runner via
  ``istari.palantir.magic``.

The module imports stdlib only (``urllib.parse``, ``urllib.request``) and
performs no network call at import time. Grants live outside agent-writable
configuration: this module cannot grant itself anything, and an empty or
invalid grant is a refusal, never a fallback.
"""

from __future__ import annotations

import urllib.parse
import urllib.request

# Only these schemes may ever reach the transport, and only on granted hosts.
ALLOWED_SCHEMES: tuple[str, ...] = ("http", "https")

USER_AGENT = "istari-blue-fetcher/1.0"

# Characters that never belong in a bare domain entry of an OperatorGrant.
_FORBIDDEN_DOMAIN_CHARS = "/:\\@?# "


class FetcherError(ValueError):
    """A grant refusal or a capped-fetch failure. Never wraps content."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise FetcherError(f"redirect refused: HTTP {code} to {newurl!r}")


class OperatorGrant:
    """The operator-declared set of domains the fetcher may touch.

    Validation rules (fail-closed):
    - ``domains`` must be a non-empty tuple/list of non-empty strings.
    - Each entry is reduced to a bare lowercase hostname: it may not contain
      a scheme, path, port, userinfo or whitespace.
    """

    __slots__ = ("domains",)

    def __init__(self, domains) -> None:
        if not isinstance(domains, (tuple, list)) or len(domains) == 0:
            raise ValueError("domains must be a non-empty tuple or list")
        cleaned: list[str] = []
        for entry in domains:
            if not isinstance(entry, str):
                raise ValueError("domain entries must be strings")
            domain = entry.strip().lower()
            if not domain:
                raise ValueError("domain entries must be non-empty")
            if any(char in domain for char in _FORBIDDEN_DOMAIN_CHARS):
                raise ValueError(
                    f"domain entry must be a bare hostname, got {entry!r}"
                )
            cleaned.append(domain)
        self.domains: tuple[str, ...] = tuple(cleaned)


def build_fetcher(grant: OperatorGrant, *, timeout, max_bytes):
    """Build a grant-checked fetcher callable ``(url) -> bytes``.

    Refuses any URL/domain outside ``grant`` BEFORE any network call, caps
    time via ``timeout`` and bytes via ``max_bytes``, and never executes
    fetched content. Invalid ``grant``/``timeout``/``max_bytes`` are rejected
    with ``ValueError`` at build time.
    """
    if not isinstance(grant, OperatorGrant):
        raise ValueError("grant must be an OperatorGrant")
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")

    def fetch(url):
        if not isinstance(url, str) or not url:
            raise FetcherError("url must be a non-empty string")
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError as exc:
            raise FetcherError(f"malformed url: {exc}") from exc
        if parsed.scheme not in ALLOWED_SCHEMES:
            raise FetcherError(f"scheme not granted: {parsed.scheme!r}")
        host = (parsed.hostname or "").lower()
        if host not in grant.domains:
            raise FetcherError(f"domain outside operator grant: {host!r}")
        # Grant check complete: only now may the transport be touched.
        request = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT}, method="GET"
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=timeout) as response:
            data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise FetcherError(f"response exceeds max_bytes={max_bytes}")
        return data

    return fetch


__all__ = ["ALLOWED_SCHEMES", "FetcherError", "OperatorGrant", "build_fetcher"]