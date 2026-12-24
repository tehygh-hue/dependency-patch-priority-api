# API.market Listing — Dependency Patch Priority & Exploit Risk API

> Status (2026-12-25): submitted to API.market — **In Review** (re-submitted 2026-12-24). Active plans: **Free trial** $0 · 50 calls / 7 days (HARD) · **Pro** $19/mo · 1,000 · **Ultra** $49/mo · 5,000. Live health: https://dependency-patch-priority-api.onrender.com/health · Catalog: https://tehygh-hue.github.io/b2b-api-mcp-hub/#dependency-patch-priority

English listing copy for API.market (20% fee, same-day payout, auto-generated MCP endpoint from OpenAPI).

## Listing fields

| Field | Value |
| --- | --- |
| **Name** | Dependency Patch Priority & Exploit Risk API |
| **Tagline** | Score any package@version for patch urgency with OSV + CISA KEV + EPSS — 0–100 score, fixed version, CI gate boolean, MCP-ready |
| **Category** | Developer Tools / Security (secondary: Data) |
| **Tags** | dependency, vulnerability, patch-priority, osv, cisa-kev, epss, exploit, cvss, supply-chain, security, devsecops, ci-cd, sbom, mcp, ai-agent |
| **OpenAPI spec** | `docs/openapi.json` (OpenAPI 3.1, stable operationIds) |
| **Base URL for listing** | `https://dependency-patch-priority-api.onrender.com` |
| **Health check** | `GET /health` |
| **Auth** | API.market managed key (the header API.market shows in your dashboard, e.g. `Authorization: Bearer $API_MARKET_KEY`) |

## Short description (≤ 160 chars)

Score any package@version for patch urgency from OSV + CISA KEV + EPSS. 0–100 score, fixed version, CI gate.

## Long description

**One call turns `package@version` into a patch-priority decision a CI pipeline or AI agent can branch on.**

Dependency Patch Priority & Exploit Risk API combines three official, free, keyless security sources —
**OSV.dev advisories**, the **CISA KEV catalog** (exploited in the wild + known ransomware use) and
**FIRST EPSS** (30-day exploit probability) — into one normalized JSON response built for DevSecOps,
platform teams, security reviewers and AI agents.

Send `ecosystem`, `package`, `version` and get back:

- **`patch_priority_score` (0–100)** + **`priority_band`** (`critical_patch_now` / `high` / `medium` / `low` / `none`) with an auditable `risk_breakdown`:
  `vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)`
  `patch_priority_score = min(100, round(top + 0.20 × sum(others)))`
- **`action_required`** — `PATCH_NOW` → `PATCH_THIS_SPRINT` → `SCHEDULE_PATCH` → `MONITOR` → `NO_ACTION`, each with concrete steps.
- **`ci_should_fail`** — boolean for CI/CD gates (`true` when `patch_priority_score >= ci_threshold`, default 75).
- **`in_cisa_kev`** / **`known_ransomware_use`** / **`kev_count`** / **`ransomware_count`** — exploit-in-the-wild flags.
- **`max_cvss`** / **`max_epss`** / **`max_epss_percentile`** — worst-case severity and exploit probability across the package's CVEs.
- **`fixed_versions`** + **`recommended_fixed_version`** — OSV `fixed` versions for this package, with the highest fix as the upgrade target.
- **`vulnerabilities[]`** — compact advisory list with CVSS score (+ vector + source), EPSS, KEV details (vendor, product, date added, due date, required action), fixed versions, per-vulnerability points and official links. Advisories that describe the same CVE (e.g. a GHSA and a PYSEC entry) are merged so a CVE is never double-counted.
- **`evidence`** — sources checked, failed sources (`partial: true`), KEV catalog version/date, EPSS date, request counts.

### Endpoints

| Method | Path | operationId (MCP tool name) | What it does |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| POST | `/v1/package-risk` | `package_patch_priority` | Patch priority score + exploit risk for one package@version |
| POST | `/v1/batch-audit` | `batch_audit_dependencies` | Audit 1–50 dependencies in one call (sorted + CI gate summary) |
| POST | `/v1/kev/check` | `kev_epss_exploit_check` | Check 1–100 CVE IDs against CISA KEV + EPSS |

### MCP-ready (AI agents can call and pay per call)

The OpenAPI spec uses stable `operationId`s, complete JSON schemas and rich descriptions, so API.market can auto-generate an MCP endpoint (Streamable HTTP). The operations become these MCP tools:

| MCP tool | Input |
| --- | --- |
| `package_patch_priority` | `{ecosystem, package, version, ci_threshold?, include_vulnerabilities?, max_vulnerabilities?}` |
| `batch_audit_dependencies` | `{items: [{ecosystem, package, version, label?}], ci_threshold?, include_vulnerabilities?, max_vulnerabilities?}` |
| `kev_epss_exploit_check` | `{cve_ids: string[] \| "CVE-…,CVE-…", include_epss?}` |
| `health_check` | none |

Suggested MCP tool description overrides (if API.market lets you edit them):

> **package_patch_priority** — Score one package@version for patch urgency using OSV.dev vulnerabilities, CISA KEV exploitation status and FIRST EPSS probability. Returns a 0–100 patch_priority_score, priority_band, action_required steps, ci_should_fail boolean, in_cisa_kev, known_ransomware_use, max_epss, fixed_versions and recommended_fixed_version.

> **batch_audit_dependencies** — Audit up to 50 dependencies (`ecosystem`, `package`, `version`) in one call. Returns per-item patch_priority_score, priority_band, ci_should_fail and recommended_fixed_version plus a batch summary (band counts, worst package, ci_should_fail for the whole batch).

> **kev_epss_exploit_check** — Check up to 100 CVE IDs against the CISA KEV catalog (in_cisa_kev, known_ransomware_use, due date, required action) and FIRST EPSS (30-day exploit probability + percentile).

Every response is a self-describing JSON envelope: `api_version`, `service`, `endpoint`, `request_id`, `generated_at`, then `query`, the result fields and `disclaimer`. No state is stored between calls and no login is needed.

## Pricing plans (API.market)

| Plan | Price | Quota | Notes |
| --- | --- | --- | --- |
| **Free trial** | $0 | 50 calls / 7 days (HARD) | Evaluation, single package checks |
| **Pro** | $19 / mo | 1,000 requests / month | Teams / repos (1 batch call audits 50 packages) |
| **Ultra** | $49 / mo | 5,000 requests / month | Security teams / release-gate automation |

Suggested rate limit: Free 1 req/s, Pro/Ultra 5 req/s. One `/v1/batch-audit` call covers up to 50 dependencies, so 1,000 requests is a large volume.

## Example requests

### Package risk — known-exploited CVE (Log4Shell)

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/package-risk" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_MARKET_KEY" \
  -d '{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}'
```

### Package risk — npm package with several CVEs

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/package-risk" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_MARKET_KEY" \
  -d '{"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "ci_threshold": 50}'
```

### Batch audit 4 dependencies (CI gate)

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/batch-audit" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_MARKET_KEY" \
  -d '{
    "items": [
      {"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
      {"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
      {"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"},
      {"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}
    ],
    "ci_threshold": 75
  }'
```

### KEV + EPSS lookup

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/kev/check" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_MARKET_KEY" \
  -d '{"cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"]}'
```

> The auth header name above is an example — use the exact header API.market shows for your listing. The service itself only checks the optional `X-RapidAPI-Proxy-Secret` header when `RAPIDAPI_PROXY_SECRET` is set, so the same deployment works behind both marketplaces.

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
  "purl": "pkg:maven/org.apache.logging.log4j/log4j-core",
  "patch_priority_score": 100,
  "priority_band": "critical_patch_now",
  "ci_should_fail": true,
  "ci_threshold": 75,
  "action_required": {
    "code": "PATCH_NOW",
    "priority": "P0_CRITICAL",
    "summary": "Critical patch priority: a known-exploited (CISA KEV) or high-probability exploit path. Upgrade or remove the package immediately.",
    "steps": [
      "Upgrade to `recommended_fixed_version` (or a later fixed release) and redeploy now.",
      "If no fixed version exists, apply the vendor mitigation or disable/remove the package.",
      "Re-run /v1/package-risk after upgrading; keep `ci_should_fail` blocks on until the score drops."
    ]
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
      "priority_components": {"cvss": 40.0, "epss": 30.0, "cisa_kev": 25.0, "ransomware": 15.0, "raw_total": 110.0},
      "fixed_versions": ["2.3.1", "2.12.2", "2.15.0"],
      "osv_url": "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    }
  ]
}
```

Full real responses for every endpoint: `docs/SAMPLE_OUTPUT.md`.

## Scoring model (v1.0)

```
vuln_priority = min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)

cvss_score        official CVSS v3.0/v3.1 base score computed from the OSV vector (0–10)
                  advisories with only a CVSS v4 vector: database_specific.severity mapped
                  (CRITICAL 9.5 · HIGH 8.0 · MODERATE 5.5 · LOW 3.0), basis in cvss_source
epss              FIRST EPSS 30-day exploit probability (0–1; max across the vuln's CVEs)
in_cisa_kev       +25 when any CVE alias is in the CISA KEV catalog
known_ransomware  +15 when the KEV entry has knownRansomwareCampaignUse = "Known"

patch_priority_score = min(100, round(top_vuln_priority + 0.20 × sum(other_vuln_priorities)))

bands: 0 none · 1–24 low · 25–49 medium · 50–74 high · 75–100 critical_patch_now
ci_should_fail = patch_priority_score >= ci_threshold (default 75)
```

- **Duplicate advisories merged:** OSV.dev returns GHSA + PYSEC entries for the same CVE on PyPI. Records sharing a CVE alias are merged into one vulnerability (raw count kept in `advisory_count_raw`).
- **Fixed versions:** only `fixed` events from OSV `affected[].ranges[]` for the requested package (GIT commit hashes skipped). `recommended_fixed_version` = highest fixed version across all matched advisories.
- **Partial upstream failure:** OSV.dev is required (503 if down). If CISA KEV or FIRST EPSS fails, the response is still 200 with `evidence.sources_failed` and `partial: true` (KEV-dependent flags become `null`).

### What it can and cannot do (be honest with buyers)

- Supported ecosystems: npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Pub, Hex, SwiftURL, ConanCenter, GitHub Actions, Debian, Alpine, Ubuntu (OSV.dev ecosystem names; common aliases like `pypi`, `cargo`, `gem`, `github-actions` accepted).
- OSV.dev answers for an **exact** package name + ecosystem + version. Maven needs `groupId:artifactId` (e.g. `org.apache.logging.log4j:log4j-core`); npm scoped names need the `@scope/name` form.
- **Informational risk scoring only** — not a guarantee of exploitability and not a security review. Verify against the linked advisory (`osv_url` / `nvd_url`).
- CVSS v4 vectors are not scored (severity label fallback is labelled in `cvss_source`). EPSS and the KEV catalog change daily (`evidence.epss_date`, `evidence.kev_catalog.version`).
- Independent tool. Not affiliated with OSV.dev, CISA or FIRST.

## Error codes

| HTTP | Meaning |
| --- | --- |
| 200 | OK |
| 401 | Missing/invalid `X-RapidAPI-Proxy-Secret` (only when `RAPIDAPI_PROXY_SECRET` is set on the server) |
| 422 | Invalid input: missing fields, unsupported ecosystem, whitespace in package/version, `ci_threshold` out of range, >50 batch items, invalid CVE id, >100 CVE ids, OSV rejected the package (HTTP 400) |
| 503 | OSV.dev failed / rate-limited (package-risk, batch-audit) or both CISA KEV and FIRST EPSS failed (kev/check) |

## API.market publish checklist

1. Deploy the service (Render free — `render.yaml` included — or Docker) and confirm `GET /health` → `{"status":"ok"}`.
2. In API.market dashboard: **Create API → Import from OpenAPI** and upload `docs/openapi.json` (or paste the deployed `/openapi.json`).
3. Set base URL to `https://<service>` and configure auth as API.market requires.
4. Check that API.market auto-generated the MCP endpoint and exposes the 4 tools (`health_check`, `package_patch_priority`, `batch_audit_dependencies`, `kev_epss_exploit_check`).
5. Create the plans (Free trial $0 · 50 calls / 7 days HARD limit · Pro $19 1,000/mo · Ultra $49 5,000/mo).
6. Test an end-to-end call through the marketplace and through the MCP endpoint.

## Notes

- **Stateless / no retention:** requests are processed in memory only. Upstream responses are cached in-process (OSV 5 min, KEV 6 h, EPSS 1 h — configurable via `CACHE_TTL_SECONDS`, `KEV_CACHE_TTL_SECONDS`, `EPSS_CACHE_TTL_SECONDS`) to keep batch calls fast.
- **Render free tier:** sleeps after ~15 min idle; first call can take ~30–60 s to wake. Upgrade the instance for SLA-sensitive agents.
- **Batch performance:** `/v1/batch-audit` queries OSV.dev once per unique package@version (up to 4 in parallel) and fetches EPSS in one batched lookup (100 CVEs per request). A 50-package audit typically completes in a few seconds.
- **Honest limits:** informational scoring only. CVSS v4 vectors are not scored. `recommended_fixed_version` is the highest fix across matched advisories — confirm your ecosystem's upgrade path in release notes.
- **Not affiliated** with OSV.dev (Google), CISA or FIRST.
