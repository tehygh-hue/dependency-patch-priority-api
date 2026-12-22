# RapidAPI Listing — Dependency Patch Priority & Exploit Risk API

Copy-paste copy for the RapidAPI Hub listing form. Everything below is English (buyer-facing).

## Listing fields

| Field | Value |
| --- | --- |
| **API Name** | Dependency Patch Priority & Exploit Risk API |
| **Title (≤ 50 chars)** | Dependency Patch Priority & Exploit Risk API |
| **One-line summary** | Score any package@version for patch urgency (OSV + CISA KEV + EPSS) — 0–100 score, fixed version, CI gate |
| **Category** | Developer Tools → Security (secondary: Data) |
| **Tags / keywords** | dependency, vulnerability, patch priority, osv, cisa kev, epss, exploit, cvss, supply chain, devsecops, ci cd, mcp |
| **Base URL** | `https://dependency-patch-priority-api.onrender.com` (replace with your Render URL) |
| **OpenAPI import** | Upload `docs/openapi.json` (RapidAPI → Add API → Import OpenAPI) |
| **Auth** | API Key (RapidAPI managed: `X-RapidAPI-Key` + `X-RapidAPI-Host`) |
| **Proxy secret** | Optional `X-RapidAPI-Proxy-Secret` (set `RAPIDAPI_PROXY_SECRET` on the server and the same value in RapidAPI's Secret Headers) |
| **Health check** | `GET /health` → `{"status":"ok"}` |

## Short description (≤ 160 chars)

Score any package@version for patch urgency from OSV + CISA KEV + EPSS. 0–100 score, fixed version, CI gate.

## Long description (Markdown for the listing page)

**Know in one call how urgently a dependency must be patched — and what to upgrade it to.**

Dependency Patch Priority & Exploit Risk API unifies three official free security feeds — **OSV.dev advisories, the CISA KEV catalog (exploited in the wild + known ransomware use) and FIRST EPSS (30-day exploit probability)** — into one normalized, decision-ready response:

- **`POST /v1/package-risk`** — send `ecosystem`, `package`, `version` and get back:
  - **`patch_priority_score` (0–100)** + `priority_band` (`critical_patch_now` / `high` / `medium` / `low` / `none`) with an auditable `risk_breakdown`
  - **`action_required`** — `PATCH_NOW` / `PATCH_THIS_SPRINT` / `SCHEDULE_PATCH` / `MONITOR` / `NO_ACTION` with concrete steps
  - **`ci_should_fail`** — boolean for CI/CD gates (`true` when `patch_priority_score >= ci_threshold`, default 75)
  - **`in_cisa_kev`**, **`known_ransomware_use`**, **`kev_count`**, **`ransomware_count`** — exploited-in-the-wild flags
  - **`max_cvss`**, **`max_epss`**, **`max_epss_percentile`** — worst-case severity and exploit probability
  - **`fixed_versions`** + **`recommended_fixed_version`** — safe upgrade target from OSV `fixed` events
  - **`vulnerabilities[]`** — merged advisory list (GHSA + PYSEC duplicates sharing a CVE are merged) with CVSS score/vector, EPSS, KEV details (vendor, product, date added, due date, required action), fixed versions, per-vulnerability points and official links
  - **`evidence`** — sources checked, failed sources (`partial: true`), KEV catalog version, EPSS date
- **`POST /v1/batch-audit`** — audit 1–50 dependencies in one call. Per-item score, band, `ci_should_fail`, KEV/EPSS flags and `recommended_fixed_version` + a batch `summary` (band counts, `ci_should_fail`, packages to patch, worst package), sorted by score.
- **`POST /v1/kev/check`** — check 1–100 CVE IDs against CISA KEV + EPSS: `in_cisa_kev`, `known_ransomware_use`, KEV vendor/product/due date/required action, EPSS probability + percentile, sorted KEV-first.

### Requests

| Endpoint | operationId | Body (key fields) |
| --- | --- | --- |
| `GET /health` | `health_check` | — |
| `POST /v1/package-risk` | `package_patch_priority` | `ecosystem`, `package`, `version`, `ci_threshold` (default 75), `include_vulnerabilities` (default true), `max_vulnerabilities` (default 20) |
| `POST /v1/batch-audit` | `batch_audit_dependencies` | `items[]` (1–50: `ecosystem`, `package`, `version`, optional `label`), `ci_threshold`, `include_vulnerabilities`, `max_vulnerabilities` |
| `POST /v1/kev/check` | `kev_epss_exploit_check` | `cve_ids` (1–100, array or comma-separated string), `include_epss` (default true) |

`ecosystem` accepts OSV.dev ecosystem names: `npm`, `PyPI`, `Go`, `Maven`, `crates.io`, `RubyGems`, `NuGet`, `Packagist`, `Pub`, `Hex`, `SwiftURL`, `ConanCenter`, `GitHub Actions`, `Debian`, `Alpine`, `Ubuntu` (case-insensitive; aliases like `pypi`, `cargo`, `gem`, `github-actions` accepted).

### Scoring model (v1.0, auditable)

```
vuln_priority = min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)

cvss_score        official CVSS v3.0/v3.1 base score computed from the OSV vector
                  (CVSS v4-only advisories: database_specific.severity mapped — CRITICAL 9.5 · HIGH 8.0 · MODERATE 5.5 · LOW 3.0)
epss              FIRST EPSS 30-day exploit probability (0–1, max across the vuln's CVEs)
in_cisa_kev       +25 when any CVE alias is in the CISA KEV catalog
known_ransomware  +15 when the KEV entry has knownRansomwareCampaignUse = "Known"

patch_priority_score = min(100, round(top_vuln_priority + 0.20 × sum(other_vuln_priorities)))

bands: 0 none · 1–24 low · 25–49 medium · 50–74 high · 75–100 critical_patch_now
ci_should_fail = patch_priority_score >= ci_threshold (default 75)
```

- **Deduplication:** OSV.dev returns GHSA + PYSEC advisories for the same CVE on PyPI; records sharing a CVE alias are merged into one vulnerability so a CVE is never double-counted (`advisory_count_raw` keeps the raw count).
- **Fixed versions:** only `fixed` events for the requested package in OSV `affected[].ranges[]` (GIT commit hashes skipped). `recommended_fixed_version` is the highest fixed version across all matched advisories.

### What it can and cannot do (be honest with buyers)

- Supported: exact package name + ecosystem + version on OSV.dev, 1–50 dependency batch audit, 1–100 CVE KEV/EPSS lookup, configurable CI threshold.
- **Informational risk scoring only** — not a guarantee of exploitability and not a security review. Verify against the linked advisory (`osv_url` / `nvd_url`).
- Maven package names need `groupId:artifactId` (e.g. `org.apache.logging.log4j:log4j-core`); npm scoped packages need `@scope/name`.
- CVSS v4 vectors are not scored (severity label fallback is labelled in `cvss_source`). EPSS and KEV data change daily (`evidence.epss_date`, `evidence.kev_catalog.version`).
- Independent tool. Not affiliated with OSV.dev, CISA or FIRST.

## Endpoints

| Method | Path | operationId | Description |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| POST | `/v1/package-risk` | `package_patch_priority` | Patch priority score + exploit risk for one package@version |
| POST | `/v1/batch-audit` | `batch_audit_dependencies` | Audit 1–50 dependencies in one call |
| POST | `/v1/kev/check` | `kev_epss_exploit_check` | Check 1–100 CVE IDs against CISA KEV + EPSS |

## Pricing plans (RapidAPI)

| Plan | Price | Quota | Notes |
| --- | --- | --- | --- |
| **Free** | $0 / mo | 20 requests / month | Evaluation, single package checks |
| **Pro** | $19 / mo | 1,000 requests / month | Teams / repos (1 batch call audits 50 packages) |
| **Ultra** | $49 / mo | 5,000 requests / month | Security teams / release-gate automation |

Suggested RapidAPI settings: hard quota per plan (no pay-per-request overage), Free plan rate limit 1 request/second, Pro/Ultra 5 requests/second.

## Example requests

### 1) Package risk — known-exploited CVE (Log4Shell)

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/package-risk" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" \
  -H "X-RapidAPI-Host: dependency-patch-priority.p.rapidapi.com" \
  -d '{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}'
```

### 2) Package risk — npm package with several CVEs

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/package-risk" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" \
  -H "X-RapidAPI-Host: dependency-patch-priority.p.rapidapi.com" \
  -d '{"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "ci_threshold": 50}'
```

### 3) Batch audit (CI gate)

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/batch-audit" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" \
  -H "X-RapidAPI-Host: dependency-patch-priority.p.rapidapi.com" \
  -d '{"items": [{"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"}, {"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}, {"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"}, {"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}], "ci_threshold": 75}'
```

### 4) KEV + EPSS lookup

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/kev/check" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Key: $RAPIDAPI_KEY" \
  -H "X-RapidAPI-Host: dependency-patch-priority.p.rapidapi.com" \
  -d '{"cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"]}'
```

## Sample response excerpt (`POST /v1/package-risk`)

```json
{
  "api_version": "1.0.0",
  "service": "dependency-patch-priority",
  "endpoint": "package_risk",
  "request_id": "0b595fce05cd",
  "generated_at": "2026-12-22T23:15:31Z",
  "ecosystem": "Maven",
  "package": "org.apache.logging.log4j:log4j-core",
  "version": "2.14.1",
  "patch_priority_score": 100,
  "priority_band": "critical_patch_now",
  "ci_should_fail": true,
  "ci_threshold": 75,
  "action_required": {
    "code": "PATCH_NOW",
    "priority": "P0_CRITICAL",
    "summary": "Critical patch priority: a known-exploited (CISA KEV) or high-probability exploit path. Upgrade or remove the package immediately.",
    "steps": ["Upgrade to `recommended_fixed_version` (or a later fixed release) and redeploy now."]
  },
  "in_cisa_kev": true,
  "known_ransomware_use": true,
  "kev_count": 2,
  "ransomware_count": 2,
  "max_cvss": 10.0,
  "max_epss": 0.99999,
  "max_epss_percentile": 1.0,
  "vulnerability_count": 8,
  "advisory_count_raw": 8,
  "recommended_fixed_version": "2.25.4",
  "vulnerabilities": [
    {
      "id": "GHSA-jfh8-c2jp-5v3q",
      "cve_ids": ["CVE-2021-44228"],
      "summary": "Remote code injection in Log4j",
      "severity": "critical",
      "cvss_score": 10.0,
      "epss": 0.99999,
      "in_cisa_kev": true,
      "known_ransomware_use": true,
      "priority_score": 100.0,
      "priority_band": "critical_patch_now",
      "fixed_versions": ["2.3.1", "2.12.2", "2.15.0"],
      "osv_url": "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"
    }
  ]
}
```

Full real responses: see `docs/SAMPLE_OUTPUT.md`.

## Error codes

| HTTP | Meaning |
| --- | --- |
| 200 | OK |
| 401 | Missing/invalid `X-RapidAPI-Proxy-Secret` (only when the server has `RAPIDAPI_PROXY_SECRET` set) |
| 422 | Invalid input: missing fields, unsupported ecosystem, whitespace in package/version, `ci_threshold` out of range, >50 batch items, invalid CVE id, >100 CVE ids, OSV rejected the package (HTTP 400) |
| 503 | OSV.dev failed / rate-limited (package-risk, batch-audit) or both CISA KEV and FIRST EPSS failed (kev/check) |

## RapidAPI publish checklist

1. Deploy the service (Render free — `render.yaml` included — or Docker).
2. Confirm `GET https://<service>/health` returns `{"status":"ok"}`.
3. In RapidAPI Studio: **Add API → Import OpenAPI** with `docs/openapi.json`.
4. Set the base URL to `https://<service>` and add the proxy-secret header (optional but recommended).
5. Create the three plans above (Free / Pro / Ultra) and attach the endpoints.
6. Run the RapidAPI "test endpoint" console against `/health`, `/v1/package-risk` with the sample body in this document, and `/v1/kev/check`.

## Notes / FAQ

- **Is anything stored?** No database, no logging of query contents. Upstream responses are cached in-process (OSV 5 min, KEV 6 h, EPSS 1 h — configurable) to speed up batches and repeated calls.
- **Does the free Render instance sleep?** Yes — Render free web services spin down after ~15 minutes of inactivity, so the first request after idle can take ~30–60 s.
- **Why does the score include KEV and EPSS in addition to CVSS?** A 9.8 CVSS that nobody exploits is less urgent than a 7.5 that is in CISA KEV and actively exploited. The three signals are combined into one 0–100 score with the weights always returned in `risk_breakdown`.
- **Why is `advisory_count_raw` different from `vulnerability_count`?** OSV.dev returns GHSA + PYSEC entries for the same CVE on PyPI. They are merged by CVE so a CVE is counted once; the raw advisory count is kept for transparency.
- **What does "partial" mean?** CISA KEV or FIRST EPSS was down or timed out; the rest of the response is still valid and the failed source is listed in `evidence.sources_failed` (KEV-dependent flags become `null`).
- **What is `recommended_fixed_version`?** The highest `fixed` version across all advisories matched for the package. Check your ecosystem's release notes for the exact minimal safe branch (e.g. Log4j 2.12.x → 2.12.4).
