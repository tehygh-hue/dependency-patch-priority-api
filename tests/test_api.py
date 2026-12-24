"""pytest suite for the Dependency Patch Priority & Exploit Risk API.

- Unit tests: CVSS v3 base score, version ordering, OSV advisory merge/dedupe,
  per-vulnerability and package scoring math (deterministic).
- Integration tests: FastAPI endpoints with OSV.dev, CISA KEV and FIRST EPSS
  mocked through ``httpx.MockTransport`` (fixtures captured from the live APIs).
- Live smoke tests (``@pytest.mark.live``): hit the real OSV.dev / CISA KEV /
  FIRST EPSS APIs through the running app. Deselect with ``-m "not live"``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.cvss import cvss_v3_base_score, normalize_severity_label
from app.main import app, get_source_client
from app.scoring import (
    ACCUMULATION_FACTOR,
    BAND_CRITICAL,
    BAND_HIGH,
    BAND_LOW,
    BAND_MEDIUM,
    BAND_NONE,
    CVSS_WEIGHT,
    EPSS_WEIGHT,
    KEV_POINTS,
    RANSOMWARE_POINTS,
    InputError,
    band_for_score,
    merge_advisories,
    normalize_ecosystem,
    score_advisory,
    version_key,
)
from app.sources import SourceClient, clear_cache

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


OSV_LODASH = _load("osv_lodash_4.17.15.json")
OSV_LOG4J = _load("osv_log4j_core_2.14.1.json")
OSV_REQUESTS = _load("osv_requests_2.19.0.json")
OSV_CLEAN = _load("osv_clean_left_pad_1.3.0.json")
OSV_DEBIAN_GLIBC_12 = _load("osv_debian_glibc_12.json")
EPSS_SAMPLE = _load("epss_sample.json")
KEV_SAMPLE = _load("kev_sample.json")

OSV_FIXTURES: dict[tuple[str, str, str], Any] = {
    ("npm", "lodash", "4.17.15"): OSV_LODASH,
    ("maven", "org.apache.logging.log4j:log4j-core", "2.14.1"): OSV_LOG4J,
    ("pypi", "requests", "2.19.0"): OSV_REQUESTS,
    ("npm", "left-pad", "1.3.0"): OSV_CLEAN,
    ("debian:12", "glibc", "2.36-9+deb12u4"): OSV_DEBIAN_GLIBC_12,
}

BATCH_BODY = {
    "items": [
        {"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
        {"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
        {"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"},
        {"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"},
    ],
    "ci_threshold": 75,
}


# --------------------------------------------------------------------------- #
# Mock upstream (same shapes as the real OSV.dev / CISA KEV / FIRST EPSS APIs)
# --------------------------------------------------------------------------- #
class FakeSources:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.fail_hosts: set[str] = set()  # e.g. {"api.osv.dev"}
        self.osv_400_keys: set[tuple[str, str, str]] = set()
        self.fail_status: dict[str, int] = {}  # host -> HTTP status (e.g. 429 / 500)

    def handle(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        self.calls.append(f"{request.method} {host}{request.url.path}")
        if host in self.fail_hosts or "all" in self.fail_hosts:
            raise httpx.ConnectError("simulated upstream failure", request=request)
        if host in self.fail_status:
            return httpx.Response(self.fail_status[host], json={"message": "simulated failure"})

        if host == "api.osv.dev":
            body = json.loads(request.content.decode("utf-8"))
            pkg = body.get("package") or {}
            key = (
                str(pkg.get("ecosystem") or "").lower(),
                str(pkg.get("name") or "").lower(),
                str(body.get("version") or ""),
            )
            if key in self.osv_400_keys:
                return httpx.Response(400, json={"message": "Invalid ecosystem or package name"})
            return httpx.Response(200, json=OSV_FIXTURES.get(key, {}))

        if host == "www.cisa.gov":
            return httpx.Response(200, json=KEV_SAMPLE)

        if host == "api.first.org":
            wanted = {c.strip().upper() for c in (request.url.params.get("cve") or "").split(",") if c.strip()}
            rows = [r for r in EPSS_SAMPLE["data"] if r["cve"].upper() in wanted]
            payload = {k: v for k, v in EPSS_SAMPLE.items() if k != "data"}
            payload["data"] = rows
            payload["total"] = len(rows)
            return httpx.Response(200, json=payload)

        return httpx.Response(599, json={"error": f"unexpected host {host}"})


@pytest.fixture(autouse=True)
def _clear_cache():
    clear_cache()
    yield
    clear_cache()


@pytest.fixture
def fake() -> FakeSources:
    return FakeSources()


@pytest.fixture
def client(fake: FakeSources):
    http = httpx.Client(transport=httpx.MockTransport(fake.handle), headers={"User-Agent": "pytest"})

    def _override():
        yield SourceClient(http)

    app.dependency_overrides[get_source_client] = _override
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    http.close()


def _post_package(client: TestClient, **body) -> dict[str, Any]:
    r = client.post("/v1/package-risk", json=body)
    assert r.status_code == 200, r.text
    return r.json()


# --------------------------------------------------------------------------- #
# Unit: CVSS v3 base score
# --------------------------------------------------------------------------- #
def test_cvss_v3_log4shell_vector_is_10():
    # Official CVE-2021-44228 vector
    vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert cvss_v3_base_score(vec) == 10.0


def test_cvss_v3_known_vectors():
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H") == 7.4
    assert cvss_v3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_cvss_v3_invalid_or_v4_returns_none():
    assert cvss_v3_base_score(None) is None
    assert cvss_v3_base_score("not-a-vector") is None
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:L") is None
    # CVSS v4 vectors are intentionally not scored
    assert cvss_v3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None


def test_severity_label_normalization():
    assert normalize_severity_label("CRITICAL") == "critical"
    assert normalize_severity_label("MODERATE") == "medium"
    assert normalize_severity_label("Low") == "low"
    assert normalize_severity_label(None) is None
    assert normalize_severity_label("weird") is None


# --------------------------------------------------------------------------- #
# Unit: version ordering, banding, ecosystem normalization
# --------------------------------------------------------------------------- #
def test_version_key_natural_order():
    assert sorted(["2.15.0", "2.3.1", "2.12.2"], key=version_key) == ["2.3.1", "2.12.2", "2.15.0"]
    assert sorted(["4.18.0", "4.17.21", "4.17.9"], key=version_key) == ["4.17.9", "4.17.21", "4.18.0"]
    assert version_key("1.0.0") < version_key("1.0.1")


def test_band_boundaries():
    assert band_for_score(0) == BAND_NONE
    assert band_for_score(0.1) == BAND_LOW
    assert band_for_score(24) == BAND_LOW
    assert band_for_score(25) == BAND_MEDIUM
    assert band_for_score(49) == BAND_MEDIUM
    assert band_for_score(50) == BAND_HIGH
    assert band_for_score(74) == BAND_HIGH
    assert band_for_score(75) == BAND_CRITICAL
    assert band_for_score(100) == BAND_CRITICAL


def test_ecosystem_normalization():
    assert normalize_ecosystem("pypi") == "PyPI"
    assert normalize_ecosystem("NPM") == "npm"
    assert normalize_ecosystem("Maven") == "Maven"
    assert normalize_ecosystem("cargo") == "crates.io"
    assert normalize_ecosystem("github-actions") == "GitHub Actions"
    with pytest.raises(InputError):
        normalize_ecosystem("commodore64")
    with pytest.raises(InputError):
        normalize_ecosystem("  ")


# --------------------------------------------------------------------------- #
# Unit: OSV advisory merge / dedupe
# --------------------------------------------------------------------------- #
def test_merge_requests_dedupes_ghsa_and_pysec_by_cve():
    merged = merge_advisories(OSV_REQUESTS["vulns"], "PyPI", "requests")
    assert len(OSV_REQUESTS["vulns"]) == 10
    assert len(merged) == 5  # 5 GHSA + 5 PYSEC entries, one pair per CVE
    by_cve = {m["cve_ids"][0]: m for m in merged}
    assert set(by_cve) == {
        "CVE-2018-18074",
        "CVE-2023-32681",
        "CVE-2024-35195",
        "CVE-2026-25645",
        "CVE-2024-47081",
    }
    x84 = by_cve["CVE-2018-18074"]
    assert x84["id"] == "GHSA-x84v-xcm2-53pg"
    assert x84["advisory_ids"] == ["GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"]
    assert x84["fixed_versions"] == ["2.20.0"]
    assert x84["severity"] == "high"
    assert x84["cvss_score"] == 7.5
    assert x84["cvss_source"] == "cvss_v3_vector"


def test_merge_lodash_collects_fixed_versions():
    merged = merge_advisories(OSV_LODASH["vulns"], "npm", "lodash")
    assert len(merged) == 5
    all_fixed = sorted({f for m in merged for f in m["fixed_versions"]}, key=version_key)
    assert "4.17.21" in all_fixed
    assert "4.18.0" in all_fixed
    log4j_shell = next(m for m in merged if "CVE-2021-23337" in m["cve_ids"])
    assert log4j_shell["fixed_versions"] == ["4.17.21"]
    assert log4j_shell["cvss_score"] == 7.2


def test_merge_log4j_cvss_and_v4_fallback():
    merged = merge_advisories(OSV_LOG4J["vulns"], "Maven", "org.apache.logging.log4j:log4j-core")
    assert len(merged) == 8
    shell = next(m for m in merged if "CVE-2021-44228" in m["cve_ids"])
    assert shell["id"] == "GHSA-jfh8-c2jp-5v3q"
    assert shell["cvss_score"] == 10.0
    assert shell["cvss_source"] == "cvss_v3_vector"
    assert "2.15.0" in shell["fixed_versions"]
    # CVSS v4-only advisories fall back to the database_specific severity label
    v4_only = next(m for m in merged if "CVE-2026-34480" in m["cve_ids"])
    assert v4_only["cvss_source"] == "database_specific_severity"
    assert v4_only["cvss_score"] == 5.5
    assert v4_only["fixed_versions"] == ["2.25.4"]


def test_merge_falls_back_to_id_when_no_cve_alias():
    raw = [
        {
            "id": "OSV-2024-0001",
            "summary": "No-CVE advisory",
            "affected": [{"package": {"name": "demo", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}],
            "database_specific": {"severity": "LOW"},
        }
    ]
    merged = merge_advisories(raw, "npm", "demo")
    assert len(merged) == 1
    assert merged[0]["id"] == "OSV-2024-0001"
    assert merged[0]["cve_ids"] == []
    assert merged[0]["fixed_versions"] == ["1.2.3"]
    assert merged[0]["cvss_score"] == 3.0
    assert merged[0]["nvd_url"] is None


# --------------------------------------------------------------------------- #
# Unit: scoring math
# --------------------------------------------------------------------------- #
def test_score_advisory_full_exploit_signals_cap_at_100():
    rec = {
        "id": "GHSA-x",
        "advisory_ids": ["GHSA-x"],
        "cve_ids": ["CVE-2021-44228"],
        "aliases": [],
        "summary": "",
        "details": "",
        "severity": "critical",
        "cvss_score": 10.0,
        "cvss_vector": "",
        "cvss_source": "cvss_v3_vector",
        "fixed_versions": [],
        "published": None,
        "modified": None,
        "references": [],
        "cwes": [],
        "osv_url": "",
        "nvd_url": None,
    }
    epss = {"CVE-2021-44228": {"epss": 0.95, "percentile": 0.99, "date": "2026-12-22"}}
    kev = {"CVE-2021-44228": {"knownRansomwareCampaignUse": "Known", "vendorProject": "Apache", "product": "Log4j2", "dateAdded": "2021-12-10", "dueDate": "2021-12-24"}}
    out = score_advisory(rec, epss, kev)
    assert out["priority_components"]["cvss"] == 10.0 * CVSS_WEIGHT
    assert out["priority_components"]["epss"] == round(0.95 * EPSS_WEIGHT, 1)
    assert out["priority_components"]["cisa_kev"] == KEV_POINTS
    assert out["priority_components"]["ransomware"] == RANSOMWARE_POINTS
    assert out["priority_score"] == 100.0
    assert out["priority_band"] == BAND_CRITICAL
    assert out["in_cisa_kev"] is True
    assert out["known_ransomware_use"] is True
    assert out["kev"]["vendor_project"] == "Apache"


def test_score_advisory_without_kev_or_epss():
    rec = {
        "id": "GHSA-y", "advisory_ids": ["GHSA-y"], "cve_ids": [], "aliases": [], "summary": "", "details": "",
        "severity": "medium", "cvss_score": 5.0, "cvss_vector": None, "cvss_source": "database_specific_severity",
        "fixed_versions": [], "published": None, "modified": None, "references": [], "cwes": [],
        "osv_url": "", "nvd_url": None,
    }
    out = score_advisory(rec, {}, {})
    assert out["priority_score"] == 20.0
    assert out["priority_band"] == BAND_LOW
    assert out["epss"] is None
    assert out["in_cisa_kev"] is False
    assert out["known_ransomware_use"] is False


def test_score_advisory_kev_unavailable_is_null():
    rec = {
        "id": "GHSA-z", "advisory_ids": ["GHSA-z"], "cve_ids": ["CVE-2024-0001"], "aliases": [], "summary": "",
        "details": "", "severity": None, "cvss_score": None, "cvss_vector": None, "cvss_source": None,
        "fixed_versions": [], "published": None, "modified": None, "references": [], "cwes": [],
        "osv_url": "", "nvd_url": None,
    }
    out = score_advisory(rec, {}, None)
    assert out["in_cisa_kev"] is None
    assert out["known_ransomware_use"] is None
    assert out["priority_score"] == 0.0
    assert out["priority_band"] == BAND_NONE


def test_accumulation_factor_constant():
    assert ACCUMULATION_FACTOR == 0.20


# --------------------------------------------------------------------------- #
# API: health, index, OpenAPI operationIds
# --------------------------------------------------------------------------- #
def test_health_and_index(client: TestClient, fake: FakeSources):
    h = client.get("/health").json()
    assert h["status"] == "ok"
    assert h["service"] == "dependency-patch-priority"
    assert h["sources"] == ["osv", "cisa_kev", "first_epss"]

    idx = client.get("/").json()
    assert "POST /v1/package-risk" in idx["endpoints"]
    assert "POST /v1/batch-audit" in idx["endpoints"]
    assert "POST /v1/kev/check" in idx["endpoints"]
    assert fake.calls == []  # no upstream calls for health/index


def test_openapi_operation_ids_are_stable(client: TestClient):
    spec = client.get("/openapi.json").json()
    assert spec["openapi"].startswith("3.1")
    ops = {
        (method.upper(), path): op["operationId"]
        for path, item in spec["paths"].items()
        for method, op in item.items()
        if isinstance(op, dict) and "operationId" in op
    }
    assert ops[("GET", "/")] == "service_index"
    assert ops[("GET", "/health")] == "health_check"
    assert ops[("POST", "/v1/package-risk")] == "package_patch_priority"
    assert ops[("POST", "/v1/batch-audit")] == "batch_audit_dependencies"
    assert ops[("POST", "/v1/kev/check")] == "kev_epss_exploit_check"


# --------------------------------------------------------------------------- #
# API: POST /v1/package-risk (mocked)
# --------------------------------------------------------------------------- #
def test_package_risk_lodash(client: TestClient):
    j = _post_package(client, ecosystem="npm", package="lodash", version="4.17.15")
    assert j["endpoint"] == "package_risk"
    assert j["service"] == "dependency-patch-priority"
    assert j["query"]["ecosystem"] == "npm"
    assert j["patch_priority_score"] == 58
    assert j["priority_band"] == "high"
    assert j["ci_should_fail"] is False
    assert j["action_required"]["code"] == "PATCH_THIS_SPRINT"
    assert j["vulnerability_count"] == 5
    assert j["advisory_count_raw"] == 5
    assert j["in_cisa_kev"] is False
    assert j["known_ransomware_use"] is False
    assert j["kev_count"] == 0
    assert j["max_cvss"] == 8.1
    assert j["max_epss"] == 0.20608
    assert j["fixed_versions"] == ["4.17.19", "4.17.21", "4.17.23", "4.18.0"]
    assert j["recommended_fixed_version"] == "4.18.0"
    assert len(j["vulnerabilities"]) == 5
    assert j["vulnerabilities_truncated"] is False
    # sorted by priority score descending
    scores = [v["priority_score"] for v in j["vulnerabilities"]]
    assert scores == sorted(scores, reverse=True)
    top = j["vulnerabilities"][0]
    assert top["id"] == "GHSA-35jh-r3h4-6jhm"
    assert top["cve_ids"] == ["CVE-2021-23337"]
    assert top["epss"] == 0.20608
    assert top["priority_components"]["cvss"] == round(7.2 * CVSS_WEIGHT, 1)
    bd = j["risk_breakdown"]
    assert bd["top_vuln_points"] == 35.0
    assert bd["other_vulnerabilities_points_sum"] == 114.5
    assert bd["raw_total"] == 57.9
    assert bd["final_score"] == 58
    assert bd["score_capped"] is False
    assert bd["scoring_model"]["accumulation_factor"] == 0.2
    ev = j["evidence"]
    assert ev["sources_failed"] == []
    assert ev["partial"] is False
    assert ev["osv_requests"] == 1
    assert ev["unique_cves"] == 5
    assert ev["epss_returned"] == 5
    assert ev["kev_catalog"]["count"] == 1863


def test_package_risk_log4j_critical_patch_now(client: TestClient):
    j = _post_package(client, ecosystem="maven", package="org.apache.logging.log4j:log4j-core", version="2.14.1")
    assert j["query"]["ecosystem"] == "Maven"
    assert j["patch_priority_score"] == 100
    assert j["priority_band"] == "critical_patch_now"
    assert j["ci_should_fail"] is True
    assert j["action_required"]["code"] == "PATCH_NOW"
    assert j["action_required"]["priority"] == "P0_CRITICAL"
    assert j["in_cisa_kev"] is True
    assert j["known_ransomware_use"] is True
    assert j["kev_count"] == 2
    assert j["ransomware_count"] == 2
    assert j["max_cvss"] == 10.0
    assert j["max_epss"] == 0.99999
    assert j["max_epss_percentile"] == 1.0
    assert j["vulnerability_count"] == 8
    assert j["recommended_fixed_version"] == "2.25.4"
    assert j["purl"] == "pkg:maven/org.apache.logging.log4j/log4j-core"
    shell = next(v for v in j["vulnerabilities"] if "CVE-2021-44228" in v["cve_ids"])
    assert shell["id"] == "GHSA-jfh8-c2jp-5v3q"
    assert shell["priority_score"] == 100.0
    assert shell["in_cisa_kev"] is True
    assert shell["known_ransomware_use"] is True
    assert shell["kev"]["vendor_project"] == "Apache"
    assert shell["kev"]["due_date"] == "2021-12-24"
    assert shell["epss"] == 0.99999
    assert shell["fixed_versions"] == ["2.3.1", "2.12.2", "2.15.0"]
    assert j["risk_breakdown"]["score_capped"] is True


def test_package_risk_requests_merges_duplicate_advisories(client: TestClient):
    j = _post_package(client, ecosystem="PyPI", package="requests", version="2.19.0")
    assert j["vulnerability_count"] == 5
    assert j["advisory_count_raw"] == 10
    assert j["patch_priority_score"] == 50
    assert j["priority_band"] == "high"
    assert j["ci_should_fail"] is False
    assert j["recommended_fixed_version"] == "2.33.0"
    top = j["vulnerabilities"][0]
    assert top["id"] == "GHSA-x84v-xcm2-53pg"
    assert top["advisory_ids"] == ["GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"]
    assert top["cve_ids"] == ["CVE-2018-18074"]
    assert top["priority_score"] == 32.1
    assert j["evidence"]["osv_advisories_returned"] == 10
    assert j["evidence"]["unique_vulnerabilities"] == 5


def test_package_risk_clean_package(client: TestClient):
    j = _post_package(client, ecosystem="npm", package="left-pad", version="1.3.0")
    assert j["patch_priority_score"] == 0
    assert j["priority_band"] == "none"
    assert j["ci_should_fail"] is False
    assert j["action_required"]["code"] == "NO_ACTION"
    assert j["vulnerability_count"] == 0
    assert j["vulnerabilities"] == []
    assert j["vulnerabilities_truncated"] is False
    assert j["fixed_versions"] == []
    assert j["recommended_fixed_version"] is None
    assert j["max_cvss"] is None
    assert j["max_epss"] is None
    assert j["in_cisa_kev"] is False
    assert j["known_ransomware_use"] is False
    assert j["risk_breakdown"]["top_vulnerability"] is None


def test_package_risk_ci_threshold_and_compact_flags(client: TestClient):
    j = _post_package(client, ecosystem="npm", package="lodash", version="4.17.15", ci_threshold=50)
    assert j["patch_priority_score"] == 58
    assert j["ci_should_fail"] is True
    assert j["ci_threshold"] == 50

    j2 = _post_package(client, ecosystem="npm", package="lodash", version="4.17.15", include_vulnerabilities=False)
    assert j2["vulnerabilities"] == []
    assert j2["vulnerabilities_truncated"] is False
    assert j2["vulnerability_count"] == 5
    assert j2["patch_priority_score"] == 58

    j3 = _post_package(client, ecosystem="npm", package="lodash", version="4.17.15", max_vulnerabilities=2)
    assert len(j3["vulnerabilities"]) == 2
    assert j3["vulnerabilities_truncated"] is True
    assert j3["patch_priority_score"] == 58  # scoring always uses all 5


def test_package_risk_epss_failure_degrades_gracefully(client: TestClient, fake: FakeSources):
    fake.fail_hosts.add("api.first.org")
    j = _post_package(client, ecosystem="npm", package="lodash", version="4.17.15")
    assert j["evidence"]["sources_failed"] == ["first_epss"]
    assert j["evidence"]["partial"] is True
    assert "first_epss" in j["evidence"]["source_errors"]
    assert j["max_epss"] is None
    assert all(v["epss"] is None for v in j["vulnerabilities"])
    assert 0 < j["patch_priority_score"] < 58
    assert j["priority_band"] in ("medium", "high")


def test_package_risk_kev_failure_degrades_gracefully(client: TestClient, fake: FakeSources):
    fake.fail_hosts.add("www.cisa.gov")
    j = _post_package(client, ecosystem="npm", package="lodash", version="4.17.15")
    assert j["evidence"]["sources_failed"] == ["cisa_kev"]
    assert j["evidence"]["partial"] is True
    assert j["in_cisa_kev"] is None
    assert j["known_ransomware_use"] is None
    assert j["kev_count"] == 0
    assert all(v["in_cisa_kev"] is None for v in j["vulnerabilities"])
    assert j["patch_priority_score"] == 58  # lodash has no KEV CVEs, so the score is unchanged


def test_package_risk_osv_failure_returns_503(client: TestClient, fake: FakeSources):
    fake.fail_hosts.add("api.osv.dev")
    r = client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": "4.17.15"})
    assert r.status_code == 503
    assert "OSV.dev" in r.json()["detail"]


def test_package_risk_osv_rate_limit_returns_503(client: TestClient, fake: FakeSources):
    fake.fail_status["api.osv.dev"] = 429
    r = client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": "4.17.15"})
    assert r.status_code == 503
    assert "429" in r.json()["detail"]


def test_package_risk_osv_400_maps_to_422(client: TestClient, fake: FakeSources):
    fake.osv_400_keys.add(("npm", "lodash", "4.17.15"))
    r = client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": "4.17.15"})
    assert r.status_code == 422
    assert "OSV.dev rejected" in r.json()["detail"]


# --------------------------------------------------------------------------- #
# API: input validation (422)
# --------------------------------------------------------------------------- #
def test_package_risk_validation_errors(client: TestClient, fake: FakeSources):
    assert client.post("/v1/package-risk", json={}).status_code == 422
    assert client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash"}).status_code == 422
    assert client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": ""}).status_code == 422

    r = client.post("/v1/package-risk", json={"ecosystem": "commodore64", "package": "lodash", "version": "4.17.15"})
    assert r.status_code == 422
    assert "Unsupported ecosystem" in r.json()["detail"]

    r = client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "bad name", "version": "1.0.0"})
    assert r.status_code == 422
    assert "whitespace" in r.json()["detail"]

    r = client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "ci_threshold": 0})
    assert r.status_code == 422
    assert fake.calls == []  # validation happens before any upstream call


def test_openapi_examples_are_valid(client: TestClient):
    spec = client.get("/openapi.json").json()
    for schema_name in ("PackageRiskRequest", "BatchAuditRequest", "KevCheckRequest"):
        schema = spec["components"]["schemas"][schema_name]
        assert schema["examples"], f"{schema_name} has no examples"


# --------------------------------------------------------------------------- #
# API: POST /v1/batch-audit (mocked)
# --------------------------------------------------------------------------- #
def test_batch_audit_four_dependencies(client: TestClient, fake: FakeSources):
    r = client.post("/v1/batch-audit", json=BATCH_BODY)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["endpoint"] == "batch_audit"
    s = j["summary"]
    assert s["total"] == 4
    assert s["with_vulnerabilities"] == 3
    assert s["no_vulnerabilities"] == 1
    assert s["bands"] == {
        "critical_patch_now": 1,
        "high": 2,
        "medium": 0,
        "low": 0,
        "none": 1,
    }
    assert s["ci_should_fail"] is True
    assert s["packages_to_patch"] == 1
    assert s["highest_score"] == 100
    assert s["worst_package"]["package"] == "org.apache.logging.log4j:log4j-core"
    assert s["worst_package"]["label"] == "api"
    assert s["kev_packages"] == 1
    assert s["ransomware_packages"] == 1
    assert s["total_vulnerabilities"] == 18

    packages = [(it["label"], it["package"], it["version"], it["patch_priority_score"], it["priority_band"]) for it in j["results"]]
    assert packages[0] == ("api", "org.apache.logging.log4j:log4j-core", "2.14.1", 100, "critical_patch_now")
    assert ("frontend", "lodash", "4.17.15", 58, "high") in packages
    assert ("legacy-bot", "requests", "2.19.0", 50, "high") in packages
    assert ("ui-utils", "left-pad", "1.3.0", 0, "none") in packages
    scores = [it["patch_priority_score"] for it in j["results"]]
    assert scores == sorted(scores, reverse=True)

    first = j["results"][0]
    assert first["ci_should_fail"] is True
    assert first["in_cisa_kev"] is True
    assert first["known_ransomware_use"] is True
    assert first["recommended_fixed_version"] == "2.25.4"
    assert first["action_required"]["code"] == "PATCH_NOW"
    assert "vulnerabilities" not in first  # include_vulnerabilities defaults to false
    clean = j["results"][-1]
    assert clean["ci_should_fail"] is False
    assert clean["action_required"]["code"] == "NO_ACTION"
    assert clean["recommended_fixed_version"] is None

    ev = j["evidence"]
    assert ev["sources_failed"] == []
    assert ev["osv_requests"] == 4
    assert ev["epss_requests"] == 1  # all 18 CVEs in one batched EPSS lookup
    assert ev["epss_returned"] == 18
    assert ev["unique_cves"] == 18


def test_batch_audit_dedupes_repeated_package(client: TestClient, fake: FakeSources):
    body = {
        "items": [
            {"label": "web", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
            {"label": "mobile", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
        ]
    }
    j = client.post("/v1/batch-audit", json=body).json()
    assert j["summary"]["total"] == 2
    assert j["evidence"]["osv_requests"] == 1
    assert j["results"][0]["label"] in ("web", "mobile")
    assert j["results"][1]["label"] in ("web", "mobile")
    assert j["results"][0]["patch_priority_score"] == j["results"][1]["patch_priority_score"] == 58


def test_batch_audit_include_vulnerabilities(client: TestClient):
    body = {**BATCH_BODY, "include_vulnerabilities": True, "max_vulnerabilities": 2}
    j = client.post("/v1/batch-audit", json=body).json()
    log4j = j["results"][0]
    assert len(log4j["vulnerabilities"]) == 2
    assert log4j["vulnerabilities_truncated"] is True
    assert log4j["vulnerability_count"] == 8
    assert log4j["vulnerabilities"][0]["id"] == "GHSA-jfh8-c2jp-5v3q"
    clean = j["results"][-1]
    assert clean["vulnerabilities"] == []
    assert clean["vulnerabilities_truncated"] is False


def test_batch_audit_ci_threshold_zero_failures(client: TestClient):
    body = {
        "items": [
            {"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"},
            {"ecosystem": "PyPI", "package": "six", "version": "1.16.0"},
        ]
    }
    j = client.post("/v1/batch-audit", json=body).json()
    assert j["summary"]["ci_should_fail"] is False
    assert j["summary"]["highest_score"] == 0
    assert j["summary"]["worst_package"] is None
    assert j["summary"]["bands"]["none"] == 2


def test_batch_audit_threshold_controls_ci_should_fail(client: TestClient):
    body = {**BATCH_BODY, "ci_threshold": 50}
    j = client.post("/v1/batch-audit", json=body).json()
    assert j["summary"]["ci_threshold"] == 50
    assert j["summary"]["packages_to_patch"] == 3  # log4j 100, lodash 58, requests 50
    flags = {it["package"]: it["ci_should_fail"] for it in j["results"]}
    assert flags["lodash"] is True
    assert flags["requests"] is True
    assert flags["left-pad"] is False


def test_batch_audit_validation_errors(client: TestClient, fake: FakeSources):
    assert client.post("/v1/batch-audit", json={"items": []}).status_code == 422
    too_many = [{"ecosystem": "npm", "package": "lodash", "version": "4.17.15"} for _ in range(51)]
    assert client.post("/v1/batch-audit", json={"items": too_many}).status_code == 422

    r = client.post("/v1/batch-audit", json={"items": [{"ecosystem": "commodore64", "package": "x", "version": "1"}]})
    assert r.status_code == 422
    assert "items[0]" in r.json()["detail"]

    r = client.post("/v1/batch-audit", json={"items": [{"ecosystem": "npm", "package": "lodash"}]})
    assert r.status_code == 422
    assert fake.calls == []


# --------------------------------------------------------------------------- #
# API: POST /v1/kev/check (mocked)
# --------------------------------------------------------------------------- #
def test_kev_check_four_cves(client: TestClient):
    r = client.post(
        "/v1/kev/check",
        json={"cve_ids": ["CVE-2020-28500", "CVE-2021-44228", "CVE-2024-23897", "CVE-2023-44487"]},
    )
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["endpoint"] == "kev_check"
    assert j["query"]["cve_ids"] == ["CVE-2020-28500", "CVE-2021-44228", "CVE-2024-23897", "CVE-2023-44487"]
    s = j["summary"]
    assert s["total"] == 4
    assert s["in_cisa_kev"] == 3
    assert s["known_ransomware_use"] == 2
    assert s["not_in_cisa_kev"] == 1
    assert s["with_epss"] == 4
    assert s["highest_epss"] == 0.99999
    assert s["kev_share"] == 0.75

    # KEV first (EPSS desc), then non-KEV
    order = [x["cve_id"] for x in j["results"]]
    assert order[0] == "CVE-2021-44228"
    assert order[-1] == "CVE-2020-28500"

    log4shell = j["results"][0]
    assert log4shell["in_cisa_kev"] is True
    assert log4shell["known_ransomware_use"] is True
    assert log4shell["epss"] == 0.99999
    assert log4shell["epss_percentile"] == 1.0
    assert log4shell["kev"]["vendor_project"] == "Apache"
    assert log4shell["kev"]["date_added"] == "2021-12-10"
    assert log4shell["kev"]["due_date"] == "2021-12-24"
    assert log4shell["nvd_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"

    http2 = next(x for x in j["results"] if x["cve_id"] == "CVE-2023-44487")
    assert http2["in_cisa_kev"] is True
    assert http2["known_ransomware_use"] is False  # KEV: knownRansomwareCampaignUse = "Unknown"
    assert http2["kev"]["vendor_project"] == "IETF"

    non_kev = j["results"][-1]
    assert non_kev["in_cisa_kev"] is False
    assert non_kev["known_ransomware_use"] is False
    assert non_kev["kev"] is None
    assert non_kev["epss"] == 0.07424
    assert j["evidence"]["sources_failed"] == []
    assert j["evidence"]["epss_requests"] == 1
    assert j["evidence"]["epss_returned"] == 4


def test_kev_check_accepts_comma_separated_string(client: TestClient):
    j = client.post("/v1/kev/check", json={"cve_ids": "cve-2021-44228, CVE-2023-44487"}).json()
    assert j["query"]["cve_ids"] == ["CVE-2021-44228", "CVE-2023-44487"]
    assert j["summary"]["total"] == 2


def test_kev_check_deduplicates_cve_ids(client: TestClient):
    j = client.post("/v1/kev/check", json={"cve_ids": ["CVE-2021-44228", "cve-2021-44228"]}).json()
    assert j["summary"]["total"] == 1


def test_kev_check_without_epss(client: TestClient):
    j = client.post("/v1/kev/check", json={"cve_ids": ["CVE-2021-44228"], "include_epss": False}).json()
    row = j["results"][0]
    assert row["in_cisa_kev"] is True
    assert row["epss"] is None
    assert row["epss_percentile"] is None
    assert j["summary"]["with_epss"] == 0
    assert j["summary"]["highest_epss"] is None
    assert j["evidence"]["sources_checked"] == ["cisa_kev"]
    assert j["evidence"]["epss_requests"] == 0


def test_kev_check_kev_failure_degrades_to_epss(client: TestClient, fake: FakeSources):
    fake.fail_hosts.add("www.cisa.gov")
    j = client.post("/v1/kev/check", json={"cve_ids": ["CVE-2021-44228"]}).json()
    assert j["evidence"]["sources_failed"] == ["cisa_kev"]
    assert j["evidence"]["partial"] is True
    row = j["results"][0]
    assert row["in_cisa_kev"] is None
    assert row["known_ransomware_use"] is None
    assert row["kev"] is None
    assert row["epss"] == 0.99999
    assert j["summary"]["in_cisa_kev"] == 0
    assert j["summary"]["not_in_cisa_kev"] is None
    assert j["summary"]["kev_share"] is None


def test_kev_check_epss_failure_degrades_to_kev(client: TestClient, fake: FakeSources):
    fake.fail_hosts.add("api.first.org")
    j = client.post("/v1/kev/check", json={"cve_ids": ["CVE-2021-44228"]}).json()
    assert j["evidence"]["sources_failed"] == ["first_epss"]
    row = j["results"][0]
    assert row["in_cisa_kev"] is True
    assert row["epss"] is None
    assert j["summary"]["with_epss"] == 0


def test_kev_check_all_sources_down_returns_503(client: TestClient, fake: FakeSources):
    fake.fail_hosts.update({"www.cisa.gov", "api.first.org"})
    r = client.post("/v1/kev/check", json={"cve_ids": ["CVE-2021-44228"]})
    assert r.status_code == 503
    assert "unavailable" in r.json()["detail"]


def test_kev_check_validation_errors(client: TestClient):
    assert client.post("/v1/kev/check", json={}).status_code == 422
    assert client.post("/v1/kev/check", json={"cve_ids": []}).status_code == 422
    assert client.post("/v1/kev/check", json={"cve_ids": ["not-a-cve"]}).status_code == 422
    r = client.post("/v1/kev/check", json={"cve_ids": ["CVE-2021-44228", "GHSA-xxxx"]})
    assert r.status_code == 422
    assert "Invalid CVE ID" in r.json()["detail"]
    too_many = [f"CVE-2021-{10000 + i}" for i in range(101)]
    assert client.post("/v1/kev/check", json={"cve_ids": too_many}).status_code == 422


# --------------------------------------------------------------------------- #
# Proxy secret guard
# --------------------------------------------------------------------------- #
def test_proxy_secret_guard(client: TestClient, monkeypatch):
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "s3cret-value")
    package_body = {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}
    batch_body = {"items": [{"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}]}
    kev_body = {"cve_ids": ["CVE-2021-44228"]}

    assert client.post("/v1/package-risk", json=package_body).status_code == 401
    assert client.post("/v1/batch-audit", json=batch_body).status_code == 401
    assert client.post("/v1/kev/check", json=kev_body).status_code == 401

    headers = {"X-RapidAPI-Proxy-Secret": "s3cret-value"}
    assert client.post("/v1/package-risk", json=package_body, headers=headers).status_code == 200
    assert client.post("/v1/batch-audit", json=batch_body, headers=headers).status_code == 200
    assert client.post("/v1/kev/check", json=kev_body, headers=headers).status_code == 200
    assert client.get("/health").status_code == 200  # health is always open


# --------------------------------------------------------------------------- #
# Live smoke tests (real OSV.dev / CISA KEV / FIRST EPSS)
# --------------------------------------------------------------------------- #
@pytest.mark.live
def test_live_package_risk_log4j():
    with TestClient(app) as c:
        r = c.post(
            "/v1/package-risk",
            json={"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
        )
        assert r.status_code == 200, r.text
        j = r.json()
        assert j["evidence"]["sources_failed"] == []
        assert j["evidence"]["partial"] is False
        assert j["patch_priority_score"] == 100
        assert j["priority_band"] == "critical_patch_now"
        assert j["ci_should_fail"] is True
        assert j["in_cisa_kev"] is True
        assert j["known_ransomware_use"] is True
        assert j["max_cvss"] == 10.0
        assert j["max_epss"] > 0.9
        assert j["action_required"]["code"] == "PATCH_NOW"
        assert j["recommended_fixed_version"] is not None
        shell = next(v for v in j["vulnerabilities"] if "CVE-2021-44228" in v["cve_ids"])
        assert shell["id"] == "GHSA-jfh8-c2jp-5v3q"
        assert shell["in_cisa_kev"] is True
        assert "2.15.0" in shell["fixed_versions"]


@pytest.mark.live
def test_live_package_risk_lodash_and_clean():
    with TestClient(app) as c:
        r = c.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": "4.17.15"})
        assert r.status_code == 200, r.text
        j = r.json()
        assert j["evidence"]["sources_failed"] == []
        assert j["vulnerability_count"] >= 4
        assert 25 <= j["patch_priority_score"] <= 100
        assert j["in_cisa_kev"] is False
        assert j["max_epss"] is not None
        assert j["recommended_fixed_version"] is not None
        assert all(v["cve_ids"] for v in j["vulnerabilities"])

        r2 = c.post("/v1/package-risk", json={"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"})
        assert r2.status_code == 200, r2.text
        j2 = r2.json()
        assert j2["evidence"]["sources_failed"] == []
        assert j2["patch_priority_score"] == 0
        assert j2["priority_band"] == "none"
        assert j2["ci_should_fail"] is False
        assert j2["action_required"]["code"] == "NO_ACTION"


@pytest.mark.live
def test_live_batch_audit():
    with TestClient(app) as c:
        r = c.post("/v1/batch-audit", json=BATCH_BODY)
        assert r.status_code == 200, r.text
        j = r.json()
        assert j["evidence"]["sources_failed"] == []
        assert j["summary"]["total"] == 4
        assert j["summary"]["ci_should_fail"] is True
        assert j["summary"]["worst_package"]["package"] == "org.apache.logging.log4j:log4j-core"
        assert j["results"][0]["patch_priority_score"] == 100
        scores = [it["patch_priority_score"] for it in j["results"]]
        assert scores == sorted(scores, reverse=True)
        assert j["results"][-1]["priority_band"] == "none"


@pytest.mark.live
def test_live_kev_check():
    with TestClient(app) as c:
        r = c.post(
            "/v1/kev/check",
            json={"cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"]},
        )
        assert r.status_code == 200, r.text
        j = r.json()
        assert j["evidence"]["sources_failed"] == []
        assert j["summary"]["in_cisa_kev"] == 3
        by_id = {x["cve_id"]: x for x in j["results"]}
        assert by_id["CVE-2021-44228"]["in_cisa_kev"] is True
        assert by_id["CVE-2021-44228"]["known_ransomware_use"] is True
        assert by_id["CVE-2021-44228"]["epss"] > 0.5
        assert by_id["CVE-2023-44487"]["known_ransomware_use"] is False
        assert by_id["CVE-2020-28500"]["in_cisa_kev"] is False
        assert all(x["epss"] is not None for x in j["results"])


@pytest.mark.live
def test_live_health_and_errors():
    with TestClient(app) as c:
        assert c.get("/health").json()["status"] == "ok"
        assert c.post("/v1/package-risk", json={}).status_code == 422
        assert c.post("/v1/kev/check", json={"cve_ids": ["nope"]}).status_code == 422


# --------------------------------------------------------------------------- #
# reviewer fixes (2026-12-24): distro CVE/KEV/EPSS, release matching, lowest safe fix, version 422
# --------------------------------------------------------------------------- #

def test_reviewer_distro_cve_from_upstream_and_id():
    raw = OSV_DEBIAN_GLIBC_12["vulns"]
    merged12 = merge_advisories(raw, "Debian", "glibc", "12")
    assert len(merged12) == 2
    tunables = next(m for m in merged12 if m["id"] == "DEBIAN-CVE-2023-4911")
    assert tunables["cve_ids"] == ["CVE-2023-4911"]
    assert tunables["fixed_versions"] == ["2.36-9+deb12u3"]
    by_id = next(m for m in merged12 if m["id"] == "DEBIAN-CVE-2021-44228")
    assert by_id["cve_ids"] == ["CVE-2021-44228"]
    assert by_id["fixed_versions"] == ["2.36-9+deb12u5"]
    # Debian 11 only has the second record's Debian:11 range — CVE-2023-4911 must not appear
    merged11 = merge_advisories(raw, "Debian", "glibc", "11")
    assert [m["id"] for m in merged11] == ["DEBIAN-CVE-2021-44228"]
    assert merged11[0]["fixed_versions"] == ["2.31-13+deb11u1"]


def test_reviewer_recommended_version_is_lowest_safe_per_branch():
    from app.scoring import recommend_fixed_version

    django_like = [
        {"fixed_versions": ["4.2.28", "5.2.11", "6.0.2"]},
        {"fixed_versions": ["5.2.16", "6.0.7"]},          # no 4.2 fix -> 4.2 branch is not safe
        {"fixed_versions": ["5.2.19", "6.0.10", "6.1.3"]},
        {"fixed_versions": ["4.2.30", "5.2.13", "6.0.4"]},
    ]
    assert recommend_fixed_version("4.2.0", django_like, "PyPI") == "5.2.19"
    # an advisory fixed only below the target branch does not block that branch
    lodash_like = [
        {"fixed_versions": ["4.17.19"]},
        {"fixed_versions": ["4.17.23"]},
        {"fixed_versions": ["4.18.0"]},
    ]
    assert recommend_fixed_version("4.17.15", lodash_like, "npm") == "4.18.0"


def test_reviewer_debian_release_matching_endpoint(client: TestClient):
    j = _post_package(client, ecosystem="Debian:12", package="glibc", version="2.36-9+deb12u4")
    assert j["query"]["ecosystem"] == "Debian"
    assert j["query"]["release"] == "12"
    cves = {c for v in j["vulnerabilities"] for c in v["cve_ids"]}
    assert "CVE-2023-4911" in cves
    # CVE from the ID itself is checked against KEV (CVE-2021-44228 is in the KEV sample)
    assert j["in_cisa_kev"] is True
    assert j["evidence"]["unique_cves"] >= 2
    # fixed versions only from Debian:12 ranges (the Debian:11 fix must not leak in)
    assert "2.36-9+deb12u3" in j["fixed_versions"]
    assert "2.31-13+deb11u1" not in j["fixed_versions"]
    assert j["recommended_fixed_version"] == "2.36-9+deb12u5"


def test_reviewer_debian_release_inferred_from_version(client: TestClient):
    j = _post_package(client, ecosystem="Debian", package="glibc", version="2.36-9+deb12u4")
    assert j["query"]["release"] == "12"
    assert j["recommended_fixed_version"] == "2.36-9+deb12u5"


def test_reviewer_invalid_version_returns_422(client: TestClient, fake: FakeSources):
    r = client.post("/v1/package-risk", json={"ecosystem": "npm", "package": "lodash", "version": "banana"})
    assert r.status_code == 422
    assert "version" in r.json()["detail"].lower()
    r = client.post("/v1/package-risk", json={"ecosystem": "Debian:12", "package": "glibc", "version": "banana"})
    assert r.status_code == 422
    r = client.post("/v1/batch-audit", json={"items": [{"ecosystem": "PyPI", "package": "Django", "version": "banana"}]})
    assert r.status_code == 422
    assert fake.calls == []  # rejected before any upstream call


def test_reviewer_distro_without_release_returns_422(client: TestClient, fake: FakeSources):
    r = client.post("/v1/package-risk", json={"ecosystem": "Alpine", "package": "openssl", "version": "3.1.4-r5"})
    assert r.status_code == 422
    assert "release" in r.json()["detail"].lower()
    assert fake.calls == []
