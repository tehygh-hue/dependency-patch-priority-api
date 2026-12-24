"""Dependency Patch Priority & Exploit Risk API — FastAPI entry point.

API.market / RapidAPI / Zyla ready: every business endpoint is a plain JSON POST
and the OpenAPI 3.1 schema is served at /openapi.json (a static copy lives in
docs/openapi.json with stable operationIds that become MCP tool names).
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Iterator

import httpx
from fastapi import Body, Depends, FastAPI, HTTPException, Request

from . import API_NAME, __version__
from .schemas import BatchAuditRequest, KevCheckRequest, PackageRiskRequest
from .scoring import (
    DEFAULT_CI_THRESHOLD,
    InputError,
    batch_audit_core,
    kev_check_core,
    package_risk_core,
)
from .sources import USER_AGENT, SourceClient, SourceError, UpstreamInputError

SOURCES = ["osv", "cisa_kev", "first_epss"]

DESCRIPTION = """
**Turn a package@version into one patch-priority score an AI agent or CI pipeline can act on.**

Dependency Patch Priority & Exploit Risk API combines three official keyless security sources —
**OSV.dev advisories**, the **CISA KEV catalog** (exploited in the wild + known ransomware use) and
**FIRST EPSS** (30-day exploit probability) — into a single **`patch_priority_score` (0–100)** with a
`priority_band`, `action_required`, `fixed_versions` and a CI gate boolean.

### What you get

- **`patch_priority_score` (0–100)** + `priority_band` (`critical_patch_now` / `high` / `medium` / `low` / `none`)
  with an auditable `risk_breakdown`:
  `vuln_priority = min(100, cvss*4 + epss*30 + 25*in_cisa_kev + 15*known_ransomware_use)`
  `patch_priority_score = min(100, round(top + 0.20 * sum(others)))`
- **`in_cisa_kev`** / **`known_ransomware_use`** / **`max_epss`** / **`kev_count`** — exploit-intel flags per package.
- **`fixed_versions`** + **`recommended_fixed_version`** — the lowest safe upgrade target to clear every matched advisory, chosen per major.minor release branch (e.g. Django 4.2.0 -> 5.2.19, not 6.1.3). For Debian / Ubuntu / Alpine pass the release (`ecosystem: "Debian:12"` or `release: "12"`); only that release's ranges and fixed versions are used. Invalid versions return HTTP 422.
- **`action_required`** (`PATCH_NOW` → `PATCH_THIS_SPRINT` → `SCHEDULE_PATCH` → `MONITOR` → `NO_ACTION`)
  and **`ci_should_fail`** (boolean; `true` when `patch_priority_score >= ci_threshold`, default 75).
- **`vulnerabilities[]`** — compact advisory list (GHSA/PYSEC duplicates sharing a CVE are merged) with CVSS, EPSS,
  KEV details, fixed versions and per-vulnerability points.

### Endpoints

| Method | Path | operationId (MCP tool name) | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata + endpoint list |
| POST | `/v1/package-risk` | `package_patch_priority` | Patch priority score for one package@version |
| POST | `/v1/batch-audit` | `batch_audit_dependencies` | Audit 1–50 dependencies in one call (CI gate summary) |
| POST | `/v1/kev/check` | `kev_epss_exploit_check` | Check 1–100 CVE IDs against CISA KEV + EPSS |

### Sources (all public, keyless, no login)

OSV.dev (`api.osv.dev`), CISA KEV feed (`cisa.gov`, CISA BOD 22-01 / 26-04 catalog) and FIRST EPSS
(`api.first.org`). Stateless: nothing is stored between calls.

### Notes and honest limits

- Informational risk scoring only — not a guarantee of exploitability and not a security review.
- OSV.dev answers for an exact package name + ecosystem + version; ecosystem spellings follow OSV
  (`PyPI`, `npm`, `Maven`, `Go`, `crates.io`, …).
- CVSS: the official CVSS v3.0/v3.1 base score is computed from the OSV vector. When an advisory only ships a
  CVSS v4 vector (not scored here) or no vector, the advisory severity label is mapped to a conservative
  CVSS-equivalent and `cvss_source` says so.
- `known_ransomware_use` comes from the CISA KEV field `knownRansomwareCampaignUse == "Known"`.
- CVE IDs for Debian / Ubuntu / Alpine advisories are read from the OSV `upstream` field (and from the advisory ID such as `DEBIAN-CVE-2023-4911`), so CISA KEV and EPSS apply to distro packages too.
- EPSS is a public model estimate of exploitation probability in the next 30 days; KPIs change daily.
- Not affiliated with OSV.dev, CISA or FIRST.
"""

from .openapi_examples import RESPONSE_EXAMPLES


app = FastAPI(
    title="Dependency Patch Priority & Exploit Risk API",
    version=__version__,
    description=DESCRIPTION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    contact={"name": "Dependency Patch Priority & Exploit Risk API"},
    license_info={"name": "Commercial API - API.market listing"},
    servers=[{"url": "/", "description": "Current host (API.market gateway or direct deployment)"}],
    openapi_tags=[
        {"name": "health", "description": "Liveness and service info"},
        {"name": "patch-priority", "description": "Dependency patch priority scoring and batch CI audit"},
        {"name": "exploit-intel", "description": "CISA KEV + FIRST EPSS exploit intelligence lookup"},
    ],
)

def _install_openapi_examples(application: FastAPI) -> None:
    """Attach media-type-level 200 response examples (trimmed real live responses, 2026-12-25)."""
    base_openapi = application.openapi

    def custom_openapi():
        if application.openapi_schema:
            return application.openapi_schema
        schema = base_openapi()
        paths = schema.get("paths", {})
        for key, example in RESPONSE_EXAMPLES.items():
            method, _, path = key.partition(" ")
            operation = (paths.get(path) or {}).get(method.lower())
            if operation is None:
                continue
            responses = operation.setdefault("responses", {})
            content = responses.setdefault("200", {}).setdefault("content", {}).setdefault("application/json", {})
            content.setdefault("example", example)
        return schema

    application.openapi = custom_openapi


_install_openapi_examples(app)



def verify_proxy_secret(request: Request) -> None:
    """Optional RapidAPI gateway check.

    When ``RAPIDAPI_PROXY_SECRET`` is set in the environment, requests must carry the matching
    ``X-RapidAPI-Proxy-Secret`` header (RapidAPI sends this automatically for secret-protected APIs).
    When the variable is unset the check is disabled. The header is read from the raw
    request so it does not appear as an input parameter in the public OpenAPI schema.
    """
    expected = os.environ.get("RAPIDAPI_PROXY_SECRET")
    if not expected:
        return
    supplied = request.headers.get("X-RapidAPI-Proxy-Secret")
    if not supplied or supplied != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-RapidAPI-Proxy-Secret header.")


def get_source_client() -> Iterator[SourceClient]:
    """FastAPI dependency: an httpx-backed source client scoped to one request.

    Tests override this dependency with an ``httpx.MockTransport`` client.
    """
    timeout = httpx.Timeout(25.0, connect=8.0)
    with httpx.Client(
        timeout=timeout,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=True,
    ) as http:
        yield SourceClient(http)


def _envelope(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "api_version": __version__,
        "service": API_NAME,
        "endpoint": endpoint,
        "request_id": uuid.uuid4().hex[:12],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        **payload,
    }


def _handle_errors(fn, *args, **kwargs) -> dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except (InputError, UpstreamInputError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SourceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get(
    "/",
    tags=["health"],
    summary="Service index",
    operation_id="service_index",
    description="Service metadata, version, endpoint list and usage notes.",
)
def root() -> dict[str, Any]:
    return {
        "service": API_NAME,
        "name": "Dependency Patch Priority & Exploit Risk API",
        "version": __version__,
        "description": (
            "Unified patch-priority scoring for package@version dependencies "
            "(OSV.dev + CISA KEV + FIRST EPSS) for CI/CD gates and AI agents."
        ),
        "docs": "/docs",
        "openapi": "/openapi.json",
        "endpoints": [
            "GET /health",
            "POST /v1/package-risk",
            "POST /v1/batch-audit",
            "POST /v1/kev/check",
        ],
        "sources": SOURCES,
        "scoring": {
            "vuln_priority": "min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)",
            "patch_priority_score": "min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
            "bands": "none 0 · low 1-24 · medium 25-49 · high 50-74 · critical_patch_now 75-100",
            "default_ci_threshold": DEFAULT_CI_THRESHOLD,
        },
        "disclaimer": "Informational risk scoring only — not a guarantee of exploitability. Independent tool, not affiliated with OSV.dev, CISA or FIRST.",
    }


@app.get(
    "/health",
    tags=["health"],
    summary="Health check",
    operation_id="health_check",
    description="Liveness probe. Returns status, service name, version and the live source list.",
)
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": API_NAME,
        "version": __version__,
        "sources": SOURCES,
    }


@app.post(
    "/v1/package-risk",
    tags=["patch-priority"],
    summary="Patch priority score + exploit risk for one package@version",
    operation_id="package_patch_priority",
    description=(
        "Look up all vulnerabilities affecting an exact package@version (OSV.dev), enrich every CVE with "
        "CISA KEV (exploited in the wild, known ransomware use) and FIRST EPSS (30-day exploit probability), "
        "then return `patch_priority_score` (0–100), `priority_band` (`critical_patch_now` / `high` / `medium` / "
        "`low` / `none`), `action_required` (code + steps), `ci_should_fail`, `in_cisa_kev`, "
        "`known_ransomware_use`, `max_epss`, `fixed_versions`, `recommended_fixed_version`, the compact "
        "`vulnerabilities` list and an auditable `risk_breakdown`."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Patch priority score, band, CI gate result, exploit intel, fixed versions, vulnerabilities and scoring breakdown.",
)
def package_risk(
    request: PackageRiskRequest = Body(...),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    payload = _handle_errors(
        package_risk_core,
        sc,
        ecosystem=request.ecosystem,
        package=request.package,
        version=request.version,
        release=request.release,
        ci_threshold=request.ci_threshold,
        include_vulnerabilities=request.include_vulnerabilities,
        max_vulnerabilities=request.max_vulnerabilities,
    )
    return _envelope("package_risk", payload)


@app.post(
    "/v1/batch-audit",
    tags=["patch-priority"],
    summary="Audit 1–50 dependencies and get a CI gate summary",
    operation_id="batch_audit_dependencies",
    description=(
        "Run the same patch-priority scoring for 1–50 dependencies (`items[]` with `ecosystem`, `package`, "
        "`version`, optional `label`). Returns per-item score, band, `ci_should_fail`, KEV/EPSS flags and "
        "`recommended_fixed_version`, plus a `summary` (band counts, worst package, `ci_should_fail` for the "
        "whole batch, packages to patch). Identical package queries inside one call are cached and shared; "
        "EPSS is fetched in one batched lookup."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Per-dependency results sorted by patch priority score, plus batch summary and source evidence.",
)
def batch_audit(
    request: BatchAuditRequest = Body(...),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    payload = _handle_errors(
        batch_audit_core,
        sc,
        items=[item.model_dump() for item in request.items],
        ci_threshold=request.ci_threshold,
        include_vulnerabilities=request.include_vulnerabilities,
        max_vulnerabilities=request.max_vulnerabilities,
    )
    return _envelope("batch_audit", payload)


@app.post(
    "/v1/kev/check",
    tags=["exploit-intel"],
    summary="Check 1–100 CVE IDs against CISA KEV + FIRST EPSS",
    operation_id="kev_epss_exploit_check",
    description=(
        "Given up to 100 CVE IDs (`cve_ids[]` or a comma-separated string), report for each whether it is in "
        "the CISA KEV catalog (`in_cisa_kev`), whether KEV flags known ransomware campaign use "
        "(`known_ransomware_use`), the KEV details (vendor, product, date added, due date, required action) "
        "and the FIRST EPSS 30-day exploit probability + percentile. Results are sorted KEV-first, then "
        "EPSS descending, with a `summary` of counts."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Per-CVE KEV membership, ransomware flag, KEV details, EPSS score and summary counts.",
)
def kev_check(
    request: KevCheckRequest = Body(...),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    payload = _handle_errors(
        kev_check_core,
        sc,
        cve_ids=request.cve_ids,
        include_epss=request.include_epss,
    )
    return _envelope("kev_check", payload)
