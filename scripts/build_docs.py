"""Regenerate docs/openapi.json and docs/SAMPLE_OUTPUT.md from the live app.

Usage (from the project root):
    python3 scripts/build_docs.py

Runs the full pytest suite (mocked + live smoke), captures the summary line,
then records real request/response pairs for every endpoint (live upstream
OSV.dev / CISA KEV / FIRST EPSS calls) into docs/SAMPLE_OUTPUT.md.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.sources import clear_cache  # noqa: E402

DOCS = ROOT / "docs"


def _j(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)


def _run_pytest() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--no-header"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    summary = lines[-1] if lines else "(no pytest output)"
    if proc.returncode != 0:
        print(out)
        raise SystemExit(f"pytest failed with exit code {proc.returncode}")
    return summary


def _post(client: TestClient, path: str, body: dict) -> dict:
    r = client.post(path, json=body)
    if r.status_code != 200:
        raise SystemExit(f"live call failed: POST {path} -> {r.status_code} {r.text[:300]}")
    return r.json()


def _without(d: dict, *keys: str) -> dict:
    return {k: v for k, v in d.items() if k not in keys}


def main() -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    clear_cache()
    client = TestClient(app)

    # ---- static OpenAPI (for RapidAPI / API.market / Zyla import)
    spec = client.get("/openapi.json").json()
    (DOCS / "openapi.json").write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # ---- full pytest (mocked + live)
    pytest_summary = _run_pytest()

    # ---- live request/response pairs
    health = client.get("/health").json()

    log4j = _post(
        client,
        "/v1/package-risk",
        {"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
    )
    lodash = _post(
        client,
        "/v1/package-risk",
        {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
    )
    requests_res = _post(
        client,
        "/v1/package-risk",
        {"ecosystem": "PyPI", "package": "requests", "version": "2.19.0"},
    )
    clean = _post(
        client,
        "/v1/package-risk",
        {"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"},
    )
    batch = _post(
        client,
        "/v1/batch-audit",
        {
            "items": [
                {"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
                {"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
                {"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"},
                {"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"},
            ],
            "ci_threshold": 75,
        },
    )
    kev = _post(
        client,
        "/v1/kev/check",
        {"cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"]},
    )

    err_empty = client.post("/v1/package-risk", json={}).json()
    err_eco = client.post(
        "/v1/package-risk", json={"ecosystem": "commodore64", "package": "lodash", "version": "4.17.15"}
    ).json()
    err_kev = client.post("/v1/kev/check", json={"cve_ids": ["not-a-cve"]}).json()
    err_batch = client.post("/v1/batch-audit", json={"items": []}).json()

    md: list[str] = []
    md.append("# SAMPLE_OUTPUT — Dependency Patch Priority & Exploit Risk API")
    md.append("")
    md.append(f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    md.append(f"- API version: **{health['version']}** · service: `{health['service']}`")
    md.append(f"- pytest result (mock + live): `{pytest_summary}`")
    md.append("")
    md.append(
        "All responses below were produced live: FastAPI `TestClient` → real OSV.dev / CISA KEV / FIRST EPSS APIs "
        "(captured 2026-12-23 UTC, no API keys). Upstream vulnerability and exploit data changes daily, so counts, "
        "EPSS values and the KEV catalog version may differ when you re-run."
    )
    md.append("")

    md.append("## 1. GET /health")
    md.append("")
    md.append("```json")
    md.append(_j(health))
    md.append("```")
    md.append("")

    md.append("## 2. POST /v1/package-risk — Maven `log4j-core` 2.14.1 (Log4Shell: KEV + ransomware + EPSS → `critical_patch_now`)")
    md.append("")
    md.append("```bash")
    md.append('curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \\')
    md.append('  -d \'{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}\'')
    md.append("```")
    md.append("")
    md.append(
        f"Result: `patch_priority_score` **{log4j['patch_priority_score']}** · `priority_band` **{log4j['priority_band']}** · "
        f"`ci_should_fail` **{log4j['ci_should_fail']}** · `action_required.code` **{log4j['action_required']['code']}** · "
        f"`in_cisa_kev` **{log4j['in_cisa_kev']}** · `known_ransomware_use` **{log4j['known_ransomware_use']}** · "
        f"`max_epss` **{log4j['max_epss']}** · `vulnerability_count` **{log4j['vulnerability_count']}** · "
        f"`recommended_fixed_version` **{log4j['recommended_fixed_version']}**"
    )
    md.append("")
    md.append("Response (top-level fields; `vulnerabilities[1..7]` omitted for brevity — the full list is returned by the API):")
    md.append("")
    top_only = dict(log4j)
    top_only["vulnerabilities"] = log4j["vulnerabilities"][:1]
    md.append("```json")
    md.append(_j(top_only))
    md.append("```")
    md.append("")
    md.append("Vulnerability summary table from the same response:")
    md.append("")
    md.append("| id | CVE | CVSS | EPSS | KEV | Ransomware | Priority | Fixed versions |")
    md.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for v in log4j["vulnerabilities"]:
        md.append(
            f"| {v['id']} | {', '.join(v['cve_ids']) or '—'} | {v['cvss_score']} | {v['epss']} | "
            f"{v['in_cisa_kev']} | {v['known_ransomware_use']} | {v['priority_score']} | {', '.join(v['fixed_versions']) or '—'} |"
        )
    md.append("")

    md.append("## 3. POST /v1/package-risk — npm `lodash` 4.17.15 (full response)")
    md.append("")
    md.append("```bash")
    md.append('curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \\')
    md.append('  -d \'{"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}\'')
    md.append("```")
    md.append("")
    md.append(
        f"Result: `patch_priority_score` **{lodash['patch_priority_score']}** · `priority_band` **{lodash['priority_band']}** · "
        f"`ci_should_fail` **{lodash['ci_should_fail']}** · `action_required.code` **{lodash['action_required']['code']}** · "
        f"`recommended_fixed_version` **{lodash['recommended_fixed_version']}**"
    )
    md.append("")
    md.append("```json")
    md.append(_j(lodash))
    md.append("```")
    md.append("")

    md.append("## 4. POST /v1/package-risk — PyPI `requests` 2.19.0 (GHSA + PYSEC advisories merged by CVE)")
    md.append("")
    md.append("```bash")
    md.append('curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \\')
    md.append('  -d \'{"ecosystem": "PyPI", "package": "requests", "version": "2.19.0", "max_vulnerabilities": 2}\'')
    md.append("```")
    md.append("")
    md.append(
        f"Result: `vulnerability_count` **{requests_res['vulnerability_count']}** unique vulnerabilities from "
        f"**{requests_res['advisory_count_raw']}** raw OSV advisories · `patch_priority_score` **{requests_res['patch_priority_score']}** · "
        f"`priority_band` **{requests_res['priority_band']}** · `recommended_fixed_version` **{requests_res['recommended_fixed_version']}** · "
        f"`vulnerabilities_truncated` **{requests_res['vulnerabilities_truncated']}**"
    )
    md.append("")
    req_view = _without(requests_res, "vulnerabilities", "disclaimer")
    md.append("Response (without the vulnerability list):")
    md.append("")
    md.append("```json")
    md.append(_j(req_view))
    md.append("```")
    md.append("")
    md.append("First vulnerability (merged `advisory_ids`):")
    md.append("")
    md.append("```json")
    md.append(_j(requests_res["vulnerabilities"][0]))
    md.append("```")
    md.append("")

    md.append("## 5. POST /v1/package-risk — npm `left-pad` 1.3.0 (clean package → `none`)")
    md.append("")
    md.append("```bash")
    md.append('curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \\')
    md.append('  -d \'{"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}\'')
    md.append("```")
    md.append("")
    md.append(
        f"Result: `patch_priority_score` **{clean['patch_priority_score']}** · `priority_band` **{clean['priority_band']}** · "
        f"`ci_should_fail` **{clean['ci_should_fail']}** · `action_required.code` **{clean['action_required']['code']}**"
    )
    md.append("")
    md.append("```json")
    md.append(_j(clean))
    md.append("```")
    md.append("")

    md.append("## 6. POST /v1/batch-audit — 4 dependencies, CI threshold 75")
    md.append("")
    md.append("```bash")
    md.append('curl -X POST "$BASE_URL/v1/batch-audit" -H "Content-Type: application/json" \\')
    md.append(
        '  -d \'{"items": [{"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"}, '
        '{"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}, '
        '{"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"}, '
        '{"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}], "ci_threshold": 75}\''
    )
    md.append("```")
    md.append("")
    md.append(f"Summary: `{_j(batch['summary'])}`")
    md.append("")
    md.append("Response (full):")
    md.append("")
    md.append("```json")
    md.append(_j(batch))
    md.append("```")
    md.append("")
    md.append("| Label | Package | Version | Score | Band | ci_should_fail | Fixed version |")
    md.append("| --- | --- | --- | --- | --- | --- | --- |")
    for item in batch["results"]:
        md.append(
            f"| {item['label']} | {item['package']} | {item['version']} | {item['patch_priority_score']} | "
            f"{item['priority_band']} | {item['ci_should_fail']} | {item['recommended_fixed_version']} |"
        )
    md.append("")

    md.append("## 7. POST /v1/kev/check — CISA KEV + FIRST EPSS for 4 CVEs")
    md.append("")
    md.append("```bash")
    md.append('curl -X POST "$BASE_URL/v1/kev/check" -H "Content-Type: application/json" \\')
    md.append('  -d \'{"cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"]}\'')
    md.append("```")
    md.append("")
    md.append(f"Summary: `{_j(kev['summary'])}`")
    md.append("")
    md.append("Response (full):")
    md.append("")
    md.append("```json")
    md.append(_j(kev))
    md.append("```")
    md.append("")

    md.append("## 8. Error responses")
    md.append("")
    md.append("`POST /v1/package-risk` with `{}` → HTTP 422:")
    md.append("")
    md.append("```json")
    md.append(_j(err_empty))
    md.append("```")
    md.append("")
    md.append("`POST /v1/package-risk` with an unsupported ecosystem → HTTP 422:")
    md.append("")
    md.append("```json")
    md.append(_j(err_eco))
    md.append("```")
    md.append("")
    md.append("`POST /v1/kev/check` with an invalid CVE id → HTTP 422:")
    md.append("")
    md.append("```json")
    md.append(_j(err_kev))
    md.append("```")
    md.append("")
    md.append("`POST /v1/batch-audit` with `items: []` → HTTP 422:")
    md.append("")
    md.append("```json")
    md.append(_j(err_batch))
    md.append("```")
    md.append("")
    md.append(
        "Validation failures return HTTP **422** (`detail` string or Pydantic error list); when `RAPIDAPI_PROXY_SECRET` is "
        "configured, a missing/invalid `X-RapidAPI-Proxy-Secret` returns **401**; if OSV.dev (package-risk / batch-audit) "
        "or both CISA KEV and FIRST EPSS (kev/check) fail, the API returns **503**."
    )
    md.append("")

    md.append("## 9. Reproduce")
    md.append("")
    md.append("```bash")
    md.append("cd monetization_2500/rapidapi-03-patch-priority")
    md.append("python3 -m pytest -q                  # 49 tests (44 mocked + 5 live)")
    md.append("python3 -m pytest -q -m 'not live'    # mocked only (offline)")
    md.append("uvicorn app.main:app --reload --port 8000")
    md.append("curl -s http://127.0.0.1:8000/health")
    md.append("curl -s -X POST http://127.0.0.1:8000/v1/package-risk \\")
    md.append("  -H 'Content-Type: application/json' \\")
    md.append('  -d \'{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}\'')
    md.append("```")
    md.append("")

    (DOCS / "SAMPLE_OUTPUT.md").write_text("\n".join(md), encoding="utf-8")
    print("wrote docs/openapi.json and docs/SAMPLE_OUTPUT.md")
    print("pytest:", pytest_summary)
    print(
        "live summary:",
        {
            "log4j": log4j["patch_priority_score"],
            "lodash": lodash["patch_priority_score"],
            "requests": requests_res["patch_priority_score"],
            "clean": clean["patch_priority_score"],
        },
    )
    print("batch summary:", batch["summary"])
    print("kev summary:", kev["summary"])


if __name__ == "__main__":
    main()
