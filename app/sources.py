"""Official keyless security feeds — fetch + TTL cache.

Three public, free, no-login sources:

  * OSV.dev                 POST https://api.osv.dev/v1/query
                            Vulnerabilities affecting one package@version
                            (npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, ...).
  * CISA KEV catalog        GET  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
                            Vulnerabilities known to be exploited in the wild, with
                            the Known-Ransomware-Campaign-Use flag and due dates.
  * FIRST EPSS API          GET  https://api.first.org/data/v1/epss?cve=...
                            30-day exploit-probability score (0–1) and percentile.

Nothing is stored; responses are cached in-process for a short TTL to make batch
audits and repeated calls fast.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import httpx

USER_AGENT = "dependency-patch-priority-api/1.0 (+https://api.market)"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

EPSS_MAX_PER_REQUEST = 100

_MISSING = object()


class SourceError(Exception):
    """An upstream security feed failed or returned an unusable response."""


class UpstreamInputError(ValueError):
    """The upstream explicitly rejected the package/version (HTTP 400)."""


class TTLCache:
    """Tiny thread-safe in-process cache with per-entry expiry."""

    def __init__(self) -> None:
        self._data: dict[Any, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get(self, key: Any) -> Any:
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return _MISSING
            expires_at, value = item
            if expires_at <= time.monotonic():
                self._data.pop(key, None)
                return _MISSING
            return value

    def set(self, key: Any, value: Any, ttl: float) -> None:
        if ttl <= 0:
            return
        with self._lock:
            self._data[key] = (time.monotonic() + ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


_CACHE = TTLCache()


def clear_cache() -> None:
    _CACHE.clear()


def _short_error(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        if isinstance(body, dict):
            return str(body.get("message") or body.get("error") or body)[:200]
        return str(body)[:200]
    except ValueError:
        return (resp.text or "").strip()[:200]


class SourceClient:
    """httpx-backed client for OSV.dev, CISA KEV and FIRST EPSS."""

    def __init__(self, http: httpx.Client, cache: TTLCache | None = None) -> None:
        self.http = http
        self.cache = cache if cache is not None else _CACHE
        self.osv_requests = 0
        self.kev_requests = 0
        self.epss_requests = 0

    # ------------------------------------------------------------------ #
    # OSV.dev — vulnerabilities affecting one package@version
    # ------------------------------------------------------------------ #
    def osv_query(self, ecosystem: str, name: str, version: str, release: str | None = None) -> list[dict[str, Any]]:
        osv_eco = f"{ecosystem}:{release}" if (release and ":" not in ecosystem and ecosystem in ("Debian", "Ubuntu", "Alpine")) else ecosystem
        key = ("osv", osv_eco.lower(), name.lower(), version)
        cached = self.cache.get(key)
        if cached is not _MISSING:
            return cached

        payload = {"package": {"name": name, "ecosystem": osv_eco}, "version": version}
        try:
            resp = self.http.post(OSV_QUERY_URL, json=payload)
        except httpx.HTTPError as exc:
            raise SourceError(f"OSV.dev request failed: {exc.__class__.__name__}: {exc}") from exc
        self.osv_requests += 1

        if resp.status_code == 400:
            raise UpstreamInputError(
                f"OSV.dev rejected the query for {osv_eco} {name} {version}: {_short_error(resp)}"
            )
        if resp.status_code == 404:
            vulns: list[dict[str, Any]] = []
        elif resp.status_code == 429:
            raise SourceError("OSV.dev rate limit reached (HTTP 429). Retry shortly.")
        elif resp.status_code != 200:
            raise SourceError(f"OSV.dev returned HTTP {resp.status_code}: {_short_error(resp)}")
        else:
            try:
                data = resp.json()
            except ValueError as exc:
                raise SourceError("OSV.dev returned invalid JSON.") from exc
            raw = data.get("vulns") if isinstance(data, dict) else None
            if raw is None:
                raw = []
            if not isinstance(raw, list):
                raise SourceError("OSV.dev returned an unexpected response shape.")
            vulns = [v for v in raw if isinstance(v, dict) and v.get("id") and not v.get("withdrawn")]

        self.cache.set(key, vulns, _env_float("CACHE_TTL_SECONDS", 300.0))
        return vulns

    # ------------------------------------------------------------------ #
    # CISA KEV catalog (whole feed, indexed by CVE)
    # ------------------------------------------------------------------ #
    def kev_catalog(self) -> dict[str, Any]:
        key = ("kev",)
        cached = self.cache.get(key)
        if cached is not _MISSING:
            return cached

        try:
            resp = self.http.get(KEV_URL)
        except httpx.HTTPError as exc:
            raise SourceError(f"CISA KEV request failed: {exc.__class__.__name__}: {exc}") from exc
        self.kev_requests += 1

        if resp.status_code != 200:
            raise SourceError(f"CISA KEV catalog returned HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise SourceError("CISA KEV catalog returned invalid JSON.") from exc
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulns, list):
            raise SourceError("CISA KEV catalog has an unexpected shape.")

        by_cve: dict[str, dict[str, Any]] = {}
        for entry in vulns:
            if isinstance(entry, dict) and entry.get("cveID"):
                by_cve[str(entry["cveID"]).upper()] = entry

        catalog = {
            "catalog_version": data.get("catalogVersion"),
            "date_released": data.get("dateReleased"),
            "count": data.get("count", len(vulns)),
            "by_cve": by_cve,
        }
        self.cache.set(key, catalog, _env_float("KEV_CACHE_TTL_SECONDS", 21600.0))
        return catalog

    # ------------------------------------------------------------------ #
    # FIRST EPSS — 30-day exploit probability for a list of CVEs
    # ------------------------------------------------------------------ #
    def epss_lookup(self, cves: list[str]) -> dict[str, dict[str, Any]]:
        unique = list(dict.fromkeys(c.upper() for c in cves if c))
        result: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for cve in unique:
            cached = self.cache.get(("epss", cve))
            if cached is _MISSING:
                missing.append(cve)
            elif cached:
                result[cve] = cached

        ttl = _env_float("EPSS_CACHE_TTL_SECONDS", 3600.0)
        for start in range(0, len(missing), EPSS_MAX_PER_REQUEST):
            chunk = missing[start : start + EPSS_MAX_PER_REQUEST]
            try:
                resp = self.http.get(
                    EPSS_URL,
                    params={"cve": ",".join(chunk), "limit": str(EPSS_MAX_PER_REQUEST)},
                )
            except httpx.HTTPError as exc:
                raise SourceError(f"FIRST EPSS request failed: {exc.__class__.__name__}: {exc}") from exc
            self.epss_requests += 1

            if resp.status_code != 200:
                raise SourceError(f"FIRST EPSS API returned HTTP {resp.status_code}")
            try:
                data = resp.json()
            except ValueError as exc:
                raise SourceError("FIRST EPSS API returned invalid JSON.") from exc
            rows = data.get("data") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                raise SourceError("FIRST EPSS API returned an unexpected shape.")

            found: dict[str, dict[str, Any]] = {}
            for row in rows:
                if not isinstance(row, dict):
                    continue
                cve = str(row.get("cve") or "").upper()
                try:
                    epss = float(row.get("epss"))
                    percentile = float(row.get("percentile"))
                except (TypeError, ValueError):
                    continue
                found[cve] = {"epss": epss, "percentile": percentile, "date": row.get("date")}

            for cve in chunk:
                rec = found.get(cve)
                self.cache.set(("epss", cve), rec if rec else {}, ttl)
                if rec:
                    result[cve] = rec
        return result
