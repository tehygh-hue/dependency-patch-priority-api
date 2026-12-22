# SAMPLE_OUTPUT — Dependency Patch Priority & Exploit Risk API

- Generated: 2026-12-22T23:15:32+00:00
- API version: **1.0.0** · service: `dependency-patch-priority`
- pytest result (mock + live): `49 passed in 2.79s`

All responses below were produced live: FastAPI `TestClient` → real OSV.dev / CISA KEV / FIRST EPSS APIs (captured 2026-12-23 UTC, no API keys). Upstream vulnerability and exploit data changes daily, so counts, EPSS values and the KEV catalog version may differ when you re-run.

## 1. GET /health

```json
{
  "status": "ok",
  "service": "dependency-patch-priority",
  "version": "1.0.0",
  "sources": [
    "osv",
    "cisa_kev",
    "first_epss"
  ]
}
```

## 2. POST /v1/package-risk — Maven `log4j-core` 2.14.1 (Log4Shell: KEV + ransomware + EPSS → `critical_patch_now`)

```bash
curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \
  -d '{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}'
```

Result: `patch_priority_score` **100** · `priority_band` **critical_patch_now** · `ci_should_fail` **True** · `action_required.code` **PATCH_NOW** · `in_cisa_kev` **True** · `known_ransomware_use` **True** · `max_epss` **0.99999** · `vulnerability_count` **8** · `recommended_fixed_version` **2.25.4**

Response (top-level fields; `vulnerabilities[1..7]` omitted for brevity — the full list is returned by the API):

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
  "vulnerability_count": 8,
  "advisory_count_raw": 8,
  "in_cisa_kev": true,
  "known_ransomware_use": true,
  "kev_count": 2,
  "ransomware_count": 2,
  "max_cvss": 10.0,
  "max_epss": 0.99999,
  "max_epss_percentile": 1.0,
  "fixed_versions": [
    "2.3.1",
    "2.3.2",
    "2.12.2",
    "2.12.3",
    "2.12.4",
    "2.15.0",
    "2.16.0",
    "2.17.0",
    "2.17.1",
    "2.25.3",
    "2.25.4"
  ],
  "recommended_fixed_version": "2.25.4",
  "vulnerabilities": [
    {
      "id": "GHSA-jfh8-c2jp-5v3q",
      "advisory_ids": [
        "GHSA-jfh8-c2jp-5v3q"
      ],
      "cve_ids": [
        "CVE-2021-44228"
      ],
      "summary": "Remote code injection in Log4j",
      "severity": "critical",
      "cvss_score": 10.0,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H",
      "cvss_source": "cvss_v3_vector",
      "epss": 0.99999,
      "epss_percentile": 1.0,
      "in_cisa_kev": true,
      "known_ransomware_use": true,
      "kev": {
        "cve_id": "CVE-2021-44228",
        "vendor_project": "Apache",
        "product": "Log4j2",
        "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability",
        "date_added": "2021-12-10",
        "due_date": "2021-12-24",
        "required_action": "For all affected software assets for which updates exist, the only acceptable remediation actions are: 1) Apply updates; OR 2) remove affected assets from agency networks. Temporary mitigations using one of the measures provided at https://www.cisa.gov/uscert/ed-22-02-apache-log4j-recommended-mitig…",
        "ransomware_use": "Known",
        "cwes": [
          "CWE-20",
          "CWE-400",
          "CWE-502"
        ]
      },
      "fixed_versions": [
        "2.3.1",
        "2.12.2",
        "2.15.0"
      ],
      "priority_score": 100.0,
      "priority_band": "critical_patch_now",
      "priority_components": {
        "cvss": 40.0,
        "epss": 30.0,
        "cisa_kev": 25.0,
        "ransomware": 15.0,
        "raw_total": 110.0
      },
      "published": "2021-12-10T00:40:56Z",
      "osv_url": "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "https://github.com/apache/logging-log4j2/pull/608",
        "https://github.com/github/advisory-database/pull/5501",
        "https://cert-portal.siemens.com/productcert/pdf/ssa-397453.pdf",
        "https://packetstormsecurity.com/files/165673/UniFi-Network-Application-Unauthenticated-Log4Shell-Remote-Code-Execution.html"
      ],
      "cwes": [
        "CWE-20",
        "CWE-400",
        "CWE-502",
        "CWE-917"
      ]
    }
  ],
  "vulnerabilities_truncated": false,
  "risk_breakdown": {
    "formula": "vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use); patch_priority_score = min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
    "top_vulnerability": {
      "id": "GHSA-jfh8-c2jp-5v3q",
      "cve_ids": [
        "CVE-2021-44228"
      ],
      "priority_score": 100.0,
      "priority_band": "critical_patch_now",
      "priority_components": {
        "cvss": 40.0,
        "epss": 30.0,
        "cisa_kev": 25.0,
        "ransomware": 15.0,
        "raw_total": 110.0
      },
      "in_cisa_kev": true,
      "known_ransomware_use": true
    },
    "top_vuln_points": 100.0,
    "other_vulnerabilities_points_sum": 309.2,
    "accumulation_factor": 0.2,
    "raw_total": 161.8,
    "final_score": 100,
    "score_capped": true,
    "scoring_model": {
      "scoring_version": "1.0",
      "vuln_priority_formula": "min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)",
      "package_score_formula": "min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
      "cvss_weight": 4.0,
      "epss_weight": 30.0,
      "kev_points": 25.0,
      "ransomware_points": 15.0,
      "accumulation_factor": 0.2,
      "max_score": 100.0,
      "priority_bands": {
        "critical_patch_now": "75-100",
        "high": "50-74",
        "medium": "25-49",
        "low": "1-24",
        "none": "0"
      },
      "cvss_source_fallbacks": {
        "cvss_v3_vector": "official CVSS v3.0 / v3.1 base score computed from the vector",
        "database_specific_severity": "CVSS-equivalent from the advisory severity label (CRITICAL 9.5 / HIGH 8.0 / MODERATE 5.5 / LOW 3.0) — used when only a CVSS v4 vector or no vector is supplied by OSV"
      }
    }
  },
  "query": {
    "ecosystem": "Maven",
    "package": "org.apache.logging.log4j:log4j-core",
    "version": "2.14.1",
    "ci_threshold": 75,
    "include_vulnerabilities": true,
    "max_vulnerabilities": 20
  },
  "evidence": {
    "sources_checked": [
      "osv",
      "cisa_kev",
      "first_epss"
    ],
    "sources_failed": [],
    "source_errors": {},
    "partial": false,
    "osv_requests": 1,
    "kev_requests": 1,
    "epss_requests": 1,
    "osv_advisories_returned": 8,
    "unique_vulnerabilities": 8,
    "unique_cves": 8,
    "kev_catalog": {
      "version": "2026.12.22",
      "released": "2026-12-22T17:44:22.387Z",
      "count": 1863
    },
    "epss_date": "2026-12-22",
    "epss_requested": 8,
    "epss_returned": 8
  },
  "disclaimer": "Informational dependency-risk scoring only — not a guarantee of exploitability and not a substitute for your own security review. Sources: OSV.dev advisories, CISA KEV catalog, FIRST EPSS (public). Independent tool, not affiliated with OSV.dev, CISA or FIRST."
}
```

Vulnerability summary table from the same response:

| id | CVE | CVSS | EPSS | KEV | Ransomware | Priority | Fixed versions |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GHSA-jfh8-c2jp-5v3q | CVE-2021-44228 | 10.0 | 0.99999 | True | True | 100.0 | 2.3.1, 2.12.2, 2.15.0 |
| GHSA-7rjr-3q55-vv33 | CVE-2021-45046 | 9.0 | 0.99978 | True | True | 100.0 | 2.3.1, 2.12.2, 2.16.0 |
| GHSA-p6xc-xr62-6r2g | CVE-2021-45105 | 8.6 | 0.99999 | False | False | 64.4 | 2.3.1, 2.12.3, 2.17.0 |
| GHSA-8489-44mv-ggj8 | CVE-2021-44832 | 6.6 | 0.97906 | False | False | 55.8 | 2.3.2, 2.12.4, 2.17.1 |
| GHSA-3pxv-7cmr-fjr4 | CVE-2026-34480 | 5.5 | 0.01169 | False | False | 22.4 | 2.25.4 |
| GHSA-vc5p-v9hr-52mj | CVE-2025-68161 | 5.5 | 0.00796 | False | False | 22.2 | 2.25.3 |
| GHSA-h383-gmxw-35v2 | CVE-2026-34479 | 5.5 | 0.00585 | False | False | 22.2 | 2.25.4 |
| GHSA-6hg6-v5c8-fphq | CVE-2026-34477 | 5.5 | 0.00614 | False | False | 22.2 | 2.25.4 |

## 3. POST /v1/package-risk — npm `lodash` 4.17.15 (full response)

```bash
curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \
  -d '{"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}'
```

Result: `patch_priority_score` **58** · `priority_band` **high** · `ci_should_fail` **False** · `action_required.code` **PATCH_THIS_SPRINT** · `recommended_fixed_version` **4.18.0**

```json
{
  "api_version": "1.0.0",
  "service": "dependency-patch-priority",
  "endpoint": "package_risk",
  "request_id": "6c8161deb45a",
  "generated_at": "2026-12-22T23:15:31Z",
  "ecosystem": "npm",
  "package": "lodash",
  "version": "4.17.15",
  "purl": "pkg:npm/lodash",
  "patch_priority_score": 58,
  "priority_band": "high",
  "ci_should_fail": false,
  "ci_threshold": 75,
  "action_required": {
    "code": "PATCH_THIS_SPRINT",
    "priority": "P1_HIGH",
    "summary": "High patch priority: serious vulnerabilities (or several advisories) — schedule the upgrade in the current sprint.",
    "steps": [
      "Plan the upgrade to `recommended_fixed_version` in the current sprint.",
      "Check whether the vulnerable code path is reachable in your application.",
      "Re-run /v1/package-risk after upgrading to confirm the score drops."
    ]
  },
  "vulnerability_count": 5,
  "advisory_count_raw": 5,
  "in_cisa_kev": false,
  "known_ransomware_use": false,
  "kev_count": 0,
  "ransomware_count": 0,
  "max_cvss": 8.1,
  "max_epss": 0.20608,
  "max_epss_percentile": 0.97646,
  "fixed_versions": [
    "4.17.19",
    "4.17.21",
    "4.17.23",
    "4.18.0"
  ],
  "recommended_fixed_version": "4.18.0",
  "vulnerabilities": [
    {
      "id": "GHSA-35jh-r3h4-6jhm",
      "advisory_ids": [
        "GHSA-35jh-r3h4-6jhm"
      ],
      "cve_ids": [
        "CVE-2021-23337"
      ],
      "summary": "Command Injection in lodash",
      "severity": "high",
      "cvss_score": 7.2,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
      "cvss_source": "cvss_v3_vector",
      "epss": 0.20608,
      "epss_percentile": 0.97646,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev": null,
      "fixed_versions": [
        "4.17.21"
      ],
      "priority_score": 35.0,
      "priority_band": "medium",
      "priority_components": {
        "cvss": 28.8,
        "epss": 6.2,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 35.0
      },
      "published": "2021-05-06T16:05:51Z",
      "osv_url": "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
        "https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c",
        "https://www.oracle.com/security-alerts/cpuoct2021.html",
        "https://www.oracle.com/security-alerts/cpujul2022.html",
        "https://www.oracle.com/security-alerts/cpujan2022.html"
      ],
      "cwes": [
        "CWE-77",
        "CWE-94"
      ]
    },
    {
      "id": "GHSA-r5fr-rjxr-66jc",
      "advisory_ids": [
        "GHSA-r5fr-rjxr-66jc"
      ],
      "cve_ids": [
        "CVE-2026-4800"
      ],
      "summary": "lodash vulnerable to Code Injection via `_.template` imports key names",
      "severity": "high",
      "cvss_score": 8.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "cvss_source": "cvss_v3_vector",
      "epss": 0.03067,
      "epss_percentile": 0.88356,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev": null,
      "fixed_versions": [
        "4.18.0"
      ],
      "priority_score": 33.3,
      "priority_band": "medium",
      "priority_components": {
        "cvss": 32.4,
        "epss": 0.9,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 33.3
      },
      "published": "2026-04-01T23:51:12Z",
      "osv_url": "https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-4800",
      "references": [
        "https://github.com/lodash/lodash/security/advisories/GHSA-r5fr-rjxr-66jc",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-4800",
        "https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c",
        "https://cna.openjsf.org/security-advisories.html",
        "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"
      ],
      "cwes": [
        "CWE-94"
      ]
    },
    {
      "id": "GHSA-p6mc-m468-83gw",
      "advisory_ids": [
        "GHSA-p6mc-m468-83gw"
      ],
      "cve_ids": [
        "CVE-2020-8203"
      ],
      "summary": "Prototype Pollution in lodash",
      "severity": "high",
      "cvss_score": 7.4,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H",
      "cvss_source": "cvss_v3_vector",
      "epss": 0.05213,
      "epss_percentile": 0.92913,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev": null,
      "fixed_versions": [
        "4.17.19"
      ],
      "priority_score": 31.2,
      "priority_band": "medium",
      "priority_components": {
        "cvss": 29.6,
        "epss": 1.6,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 31.2
      },
      "published": "2020-07-15T19:15:48Z",
      "osv_url": "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
        "https://github.com/lodash/lodash/issues/4744",
        "https://github.com/lodash/lodash/issues/4874",
        "https://github.com/github/advisory-database/pull/2884",
        "https://github.com/lodash/lodash/commit/c84fe82760fb2d3e03a63379b297a1cc1a2fce12"
      ],
      "cwes": [
        "CWE-1321",
        "CWE-770"
      ]
    },
    {
      "id": "GHSA-xxjr-mmjv-4gpg",
      "advisory_ids": [
        "GHSA-xxjr-mmjv-4gpg"
      ],
      "cve_ids": [
        "CVE-2025-13465"
      ],
      "summary": "Lodash has Prototype Pollution Vulnerability in `_.unset`, `_.omit`, and `_.pullAt` functions",
      "severity": "medium",
      "cvss_score": 6.5,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
      "cvss_source": "cvss_v3_vector",
      "epss": 0.01953,
      "epss_percentile": 0.81421,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev": null,
      "fixed_versions": [
        "4.17.23"
      ],
      "priority_score": 26.6,
      "priority_band": "medium",
      "priority_components": {
        "cvss": 26.0,
        "epss": 0.6,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 26.6
      },
      "published": "2026-01-21T23:01:22Z",
      "osv_url": "https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2025-13465",
      "references": [
        "https://github.com/lodash/lodash/security/advisories/GHSA-xxjr-mmjv-4gpg",
        "https://nvd.nist.gov/vuln/detail/CVE-2025-13465",
        "https://github.com/lodash/lodash/commit/edadd452146f7e4bad4ea684e955708931d84d81",
        "https://access.redhat.com/errata/RHSA-2026:41941",
        "https://access.redhat.com/errata/RHSA-2026:41928"
      ],
      "cwes": [
        "CWE-1321"
      ]
    },
    {
      "id": "GHSA-29mw-wpgm-hmr9",
      "advisory_ids": [
        "GHSA-29mw-wpgm-hmr9"
      ],
      "cve_ids": [
        "CVE-2020-28500"
      ],
      "summary": "Regular Expression Denial of Service (ReDoS) in lodash",
      "severity": "medium",
      "cvss_score": 5.3,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
      "cvss_source": "cvss_v3_vector",
      "epss": 0.07424,
      "epss_percentile": 0.94731,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev": null,
      "fixed_versions": [
        "4.17.21"
      ],
      "priority_score": 23.4,
      "priority_band": "low",
      "priority_components": {
        "cvss": 21.2,
        "epss": 2.2,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 23.4
      },
      "published": "2022-01-06T20:30:46Z",
      "osv_url": "https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2020-28500",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2020-28500",
        "https://github.com/github/advisory-database/pull/6139",
        "https://github.com/lodash/lodash/pull/5065",
        "https://github.com/lodash/lodash/pull/5065/commits/02906b8191d3c100c193fe6f7b27d1c40f200bb7",
        "https://github.com/lodash/lodash/commit/c4847ebe7d14540bb28a8b932a9ce1b9ecbfee1a"
      ],
      "cwes": [
        "CWE-1333",
        "CWE-400"
      ]
    }
  ],
  "vulnerabilities_truncated": false,
  "risk_breakdown": {
    "formula": "vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use); patch_priority_score = min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
    "top_vulnerability": {
      "id": "GHSA-35jh-r3h4-6jhm",
      "cve_ids": [
        "CVE-2021-23337"
      ],
      "priority_score": 35.0,
      "priority_band": "medium",
      "priority_components": {
        "cvss": 28.8,
        "epss": 6.2,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 35.0
      },
      "in_cisa_kev": false,
      "known_ransomware_use": false
    },
    "top_vuln_points": 35.0,
    "other_vulnerabilities_points_sum": 114.5,
    "accumulation_factor": 0.2,
    "raw_total": 57.9,
    "final_score": 58,
    "score_capped": false,
    "scoring_model": {
      "scoring_version": "1.0",
      "vuln_priority_formula": "min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)",
      "package_score_formula": "min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
      "cvss_weight": 4.0,
      "epss_weight": 30.0,
      "kev_points": 25.0,
      "ransomware_points": 15.0,
      "accumulation_factor": 0.2,
      "max_score": 100.0,
      "priority_bands": {
        "critical_patch_now": "75-100",
        "high": "50-74",
        "medium": "25-49",
        "low": "1-24",
        "none": "0"
      },
      "cvss_source_fallbacks": {
        "cvss_v3_vector": "official CVSS v3.0 / v3.1 base score computed from the vector",
        "database_specific_severity": "CVSS-equivalent from the advisory severity label (CRITICAL 9.5 / HIGH 8.0 / MODERATE 5.5 / LOW 3.0) — used when only a CVSS v4 vector or no vector is supplied by OSV"
      }
    }
  },
  "query": {
    "ecosystem": "npm",
    "package": "lodash",
    "version": "4.17.15",
    "ci_threshold": 75,
    "include_vulnerabilities": true,
    "max_vulnerabilities": 20
  },
  "evidence": {
    "sources_checked": [
      "osv",
      "cisa_kev",
      "first_epss"
    ],
    "sources_failed": [],
    "source_errors": {},
    "partial": false,
    "osv_requests": 1,
    "kev_requests": 0,
    "epss_requests": 1,
    "osv_advisories_returned": 5,
    "unique_vulnerabilities": 5,
    "unique_cves": 5,
    "kev_catalog": {
      "version": "2026.12.22",
      "released": "2026-12-22T17:44:22.387Z",
      "count": 1863
    },
    "epss_date": "2026-12-22",
    "epss_requested": 5,
    "epss_returned": 5
  },
  "disclaimer": "Informational dependency-risk scoring only — not a guarantee of exploitability and not a substitute for your own security review. Sources: OSV.dev advisories, CISA KEV catalog, FIRST EPSS (public). Independent tool, not affiliated with OSV.dev, CISA or FIRST."
}
```

## 4. POST /v1/package-risk — PyPI `requests` 2.19.0 (GHSA + PYSEC advisories merged by CVE)

```bash
curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \
  -d '{"ecosystem": "PyPI", "package": "requests", "version": "2.19.0", "max_vulnerabilities": 2}'
```

Result: `vulnerability_count` **5** unique vulnerabilities from **10** raw OSV advisories · `patch_priority_score` **50** · `priority_band` **high** · `recommended_fixed_version` **2.33.0** · `vulnerabilities_truncated` **False**

Response (without the vulnerability list):

```json
{
  "api_version": "1.0.0",
  "service": "dependency-patch-priority",
  "endpoint": "package_risk",
  "request_id": "257118a624c8",
  "generated_at": "2026-12-22T23:15:31Z",
  "ecosystem": "PyPI",
  "package": "requests",
  "version": "2.19.0",
  "purl": "pkg:pypi/requests",
  "patch_priority_score": 50,
  "priority_band": "high",
  "ci_should_fail": false,
  "ci_threshold": 75,
  "action_required": {
    "code": "PATCH_THIS_SPRINT",
    "priority": "P1_HIGH",
    "summary": "High patch priority: serious vulnerabilities (or several advisories) — schedule the upgrade in the current sprint.",
    "steps": [
      "Plan the upgrade to `recommended_fixed_version` in the current sprint.",
      "Check whether the vulnerable code path is reachable in your application.",
      "Re-run /v1/package-risk after upgrading to confirm the score drops."
    ]
  },
  "vulnerability_count": 5,
  "advisory_count_raw": 10,
  "in_cisa_kev": false,
  "known_ransomware_use": false,
  "kev_count": 0,
  "ransomware_count": 0,
  "max_cvss": 7.5,
  "max_epss": 0.06925,
  "max_epss_percentile": 0.94408,
  "fixed_versions": [
    "2.20.0",
    "2.31.0",
    "2.32.0",
    "2.32.4",
    "2.33.0"
  ],
  "recommended_fixed_version": "2.33.0",
  "vulnerabilities_truncated": false,
  "risk_breakdown": {
    "formula": "vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use); patch_priority_score = min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
    "top_vulnerability": {
      "id": "GHSA-x84v-xcm2-53pg",
      "cve_ids": [
        "CVE-2018-18074"
      ],
      "priority_score": 32.1,
      "priority_band": "medium",
      "priority_components": {
        "cvss": 30.0,
        "epss": 2.1,
        "cisa_kev": 0.0,
        "ransomware": 0.0,
        "raw_total": 32.1
      },
      "in_cisa_kev": false,
      "known_ransomware_use": false
    },
    "top_vuln_points": 32.1,
    "other_vulnerabilities_points_sum": 91.4,
    "accumulation_factor": 0.2,
    "raw_total": 50.4,
    "final_score": 50,
    "score_capped": false,
    "scoring_model": {
      "scoring_version": "1.0",
      "vuln_priority_formula": "min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)",
      "package_score_formula": "min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
      "cvss_weight": 4.0,
      "epss_weight": 30.0,
      "kev_points": 25.0,
      "ransomware_points": 15.0,
      "accumulation_factor": 0.2,
      "max_score": 100.0,
      "priority_bands": {
        "critical_patch_now": "75-100",
        "high": "50-74",
        "medium": "25-49",
        "low": "1-24",
        "none": "0"
      },
      "cvss_source_fallbacks": {
        "cvss_v3_vector": "official CVSS v3.0 / v3.1 base score computed from the vector",
        "database_specific_severity": "CVSS-equivalent from the advisory severity label (CRITICAL 9.5 / HIGH 8.0 / MODERATE 5.5 / LOW 3.0) — used when only a CVSS v4 vector or no vector is supplied by OSV"
      }
    }
  },
  "query": {
    "ecosystem": "PyPI",
    "package": "requests",
    "version": "2.19.0",
    "ci_threshold": 75,
    "include_vulnerabilities": true,
    "max_vulnerabilities": 20
  },
  "evidence": {
    "sources_checked": [
      "osv",
      "cisa_kev",
      "first_epss"
    ],
    "sources_failed": [],
    "source_errors": {},
    "partial": false,
    "osv_requests": 1,
    "kev_requests": 0,
    "epss_requests": 1,
    "osv_advisories_returned": 10,
    "unique_vulnerabilities": 5,
    "unique_cves": 5,
    "kev_catalog": {
      "version": "2026.12.22",
      "released": "2026-12-22T17:44:22.387Z",
      "count": 1863
    },
    "epss_date": "2026-12-22",
    "epss_requested": 5,
    "epss_returned": 5
  }
}
```

First vulnerability (merged `advisory_ids`):

```json
{
  "id": "GHSA-x84v-xcm2-53pg",
  "advisory_ids": [
    "GHSA-x84v-xcm2-53pg",
    "PYSEC-2018-28"
  ],
  "cve_ids": [
    "CVE-2018-18074"
  ],
  "summary": "Insufficiently Protected Credentials in Requests",
  "severity": "high",
  "cvss_score": 7.5,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "cvss_source": "cvss_v3_vector",
  "epss": 0.06925,
  "epss_percentile": 0.94408,
  "in_cisa_kev": false,
  "known_ransomware_use": false,
  "kev": null,
  "fixed_versions": [
    "2.20.0"
  ],
  "priority_score": 32.1,
  "priority_band": "medium",
  "priority_components": {
    "cvss": 30.0,
    "epss": 2.1,
    "cisa_kev": 0.0,
    "ransomware": 0.0,
    "raw_total": 32.1
  },
  "published": "2018-10-09T17:29:00Z",
  "osv_url": "https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg",
  "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
  "references": [
    "https://nvd.nist.gov/vuln/detail/CVE-2018-18074",
    "https://github.com/requests/requests/issues/4716",
    "https://github.com/requests/requests/pull/4718",
    "https://github.com/requests/requests/commit/c45d7c49ea75133e52ab22a8e9e13173938e36ff",
    "https://access.redhat.com/errata/RHSA-2019:2035"
  ],
  "cwes": [
    "CWE-522"
  ]
}
```

## 5. POST /v1/package-risk — npm `left-pad` 1.3.0 (clean package → `none`)

```bash
curl -X POST "$BASE_URL/v1/package-risk" -H "Content-Type: application/json" \
  -d '{"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}'
```

Result: `patch_priority_score` **0** · `priority_band` **none** · `ci_should_fail` **False** · `action_required.code` **NO_ACTION**

```json
{
  "api_version": "1.0.0",
  "service": "dependency-patch-priority",
  "endpoint": "package_risk",
  "request_id": "03a621194f53",
  "generated_at": "2026-12-22T23:15:32Z",
  "ecosystem": "npm",
  "package": "left-pad",
  "version": "1.3.0",
  "purl": null,
  "patch_priority_score": 0,
  "priority_band": "none",
  "ci_should_fail": false,
  "ci_threshold": 75,
  "action_required": {
    "code": "NO_ACTION",
    "priority": "P4_NONE",
    "summary": "No known vulnerabilities for this exact package version in OSV.dev.",
    "steps": [
      "No action required for this version."
    ]
  },
  "vulnerability_count": 0,
  "advisory_count_raw": 0,
  "in_cisa_kev": false,
  "known_ransomware_use": false,
  "kev_count": 0,
  "ransomware_count": 0,
  "max_cvss": null,
  "max_epss": null,
  "max_epss_percentile": null,
  "fixed_versions": [],
  "recommended_fixed_version": null,
  "vulnerabilities": [],
  "vulnerabilities_truncated": false,
  "risk_breakdown": {
    "formula": "vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use); patch_priority_score = min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
    "top_vulnerability": null,
    "top_vuln_points": 0.0,
    "other_vulnerabilities_points_sum": 0.0,
    "accumulation_factor": 0.2,
    "raw_total": 0.0,
    "final_score": 0,
    "score_capped": false,
    "scoring_model": {
      "scoring_version": "1.0",
      "vuln_priority_formula": "min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)",
      "package_score_formula": "min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))",
      "cvss_weight": 4.0,
      "epss_weight": 30.0,
      "kev_points": 25.0,
      "ransomware_points": 15.0,
      "accumulation_factor": 0.2,
      "max_score": 100.0,
      "priority_bands": {
        "critical_patch_now": "75-100",
        "high": "50-74",
        "medium": "25-49",
        "low": "1-24",
        "none": "0"
      },
      "cvss_source_fallbacks": {
        "cvss_v3_vector": "official CVSS v3.0 / v3.1 base score computed from the vector",
        "database_specific_severity": "CVSS-equivalent from the advisory severity label (CRITICAL 9.5 / HIGH 8.0 / MODERATE 5.5 / LOW 3.0) — used when only a CVSS v4 vector or no vector is supplied by OSV"
      }
    }
  },
  "query": {
    "ecosystem": "npm",
    "package": "left-pad",
    "version": "1.3.0",
    "ci_threshold": 75,
    "include_vulnerabilities": true,
    "max_vulnerabilities": 20
  },
  "evidence": {
    "sources_checked": [
      "osv",
      "cisa_kev",
      "first_epss"
    ],
    "sources_failed": [],
    "source_errors": {},
    "partial": false,
    "osv_requests": 1,
    "kev_requests": 0,
    "epss_requests": 0,
    "osv_advisories_returned": 0,
    "unique_vulnerabilities": 0,
    "unique_cves": 0,
    "kev_catalog": {
      "version": "2026.12.22",
      "released": "2026-12-22T17:44:22.387Z",
      "count": 1863
    },
    "epss_date": null,
    "epss_requested": 0,
    "epss_returned": 0
  },
  "disclaimer": "Informational dependency-risk scoring only — not a guarantee of exploitability and not a substitute for your own security review. Sources: OSV.dev advisories, CISA KEV catalog, FIRST EPSS (public). Independent tool, not affiliated with OSV.dev, CISA or FIRST."
}
```

## 6. POST /v1/batch-audit — 4 dependencies, CI threshold 75

```bash
curl -X POST "$BASE_URL/v1/batch-audit" -H "Content-Type: application/json" \
  -d '{"items": [{"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"}, {"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}, {"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"}, {"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}], "ci_threshold": 75}'
```

Summary: `{
  "total": 4,
  "with_vulnerabilities": 3,
  "no_vulnerabilities": 1,
  "bands": {
    "critical_patch_now": 1,
    "high": 2,
    "medium": 0,
    "low": 0,
    "none": 1
  },
  "ci_should_fail": true,
  "ci_threshold": 75,
  "packages_to_patch": 1,
  "highest_score": 100,
  "worst_package": {
    "label": "api",
    "ecosystem": "Maven",
    "package": "org.apache.logging.log4j:log4j-core",
    "version": "2.14.1",
    "patch_priority_score": 100,
    "priority_band": "critical_patch_now"
  },
  "kev_packages": 1,
  "ransomware_packages": 1,
  "total_vulnerabilities": 18
}`

Response (full):

```json
{
  "api_version": "1.0.0",
  "service": "dependency-patch-priority",
  "endpoint": "batch_audit",
  "request_id": "69fe9e678f28",
  "generated_at": "2026-12-22T23:15:32Z",
  "query": {
    "item_count": 4,
    "ci_threshold": 75,
    "include_vulnerabilities": false,
    "max_vulnerabilities": 3
  },
  "summary": {
    "total": 4,
    "with_vulnerabilities": 3,
    "no_vulnerabilities": 1,
    "bands": {
      "critical_patch_now": 1,
      "high": 2,
      "medium": 0,
      "low": 0,
      "none": 1
    },
    "ci_should_fail": true,
    "ci_threshold": 75,
    "packages_to_patch": 1,
    "highest_score": 100,
    "worst_package": {
      "label": "api",
      "ecosystem": "Maven",
      "package": "org.apache.logging.log4j:log4j-core",
      "version": "2.14.1",
      "patch_priority_score": 100,
      "priority_band": "critical_patch_now"
    },
    "kev_packages": 1,
    "ransomware_packages": 1,
    "total_vulnerabilities": 18
  },
  "results": [
    {
      "label": "api",
      "ecosystem": "Maven",
      "package": "org.apache.logging.log4j:log4j-core",
      "version": "2.14.1",
      "vulnerability_count": 8,
      "patch_priority_score": 100,
      "priority_band": "critical_patch_now",
      "ci_should_fail": true,
      "in_cisa_kev": true,
      "known_ransomware_use": true,
      "kev_count": 2,
      "ransomware_count": 2,
      "max_cvss": 10.0,
      "max_epss": 0.99999,
      "max_epss_percentile": 1.0,
      "recommended_fixed_version": "2.25.4",
      "action_required": {
        "code": "PATCH_NOW",
        "priority": "P0_CRITICAL",
        "summary": "Critical patch priority: a known-exploited (CISA KEV) or high-probability exploit path. Upgrade or remove the package immediately.",
        "steps": [
          "Upgrade to `recommended_fixed_version` (or a later fixed release) and redeploy now.",
          "If no fixed version exists, apply the vendor mitigation or disable/remove the package.",
          "Re-run /v1/package-risk after upgrading; keep `ci_should_fail` blocks on until the score drops."
        ]
      }
    },
    {
      "label": "frontend",
      "ecosystem": "npm",
      "package": "lodash",
      "version": "4.17.15",
      "vulnerability_count": 5,
      "patch_priority_score": 58,
      "priority_band": "high",
      "ci_should_fail": false,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev_count": 0,
      "ransomware_count": 0,
      "max_cvss": 8.1,
      "max_epss": 0.20608,
      "max_epss_percentile": 0.97646,
      "recommended_fixed_version": "4.18.0",
      "action_required": {
        "code": "PATCH_THIS_SPRINT",
        "priority": "P1_HIGH",
        "summary": "High patch priority: serious vulnerabilities (or several advisories) — schedule the upgrade in the current sprint.",
        "steps": [
          "Plan the upgrade to `recommended_fixed_version` in the current sprint.",
          "Check whether the vulnerable code path is reachable in your application.",
          "Re-run /v1/package-risk after upgrading to confirm the score drops."
        ]
      }
    },
    {
      "label": "legacy-bot",
      "ecosystem": "PyPI",
      "package": "requests",
      "version": "2.19.0",
      "vulnerability_count": 5,
      "patch_priority_score": 50,
      "priority_band": "high",
      "ci_should_fail": false,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev_count": 0,
      "ransomware_count": 0,
      "max_cvss": 7.5,
      "max_epss": 0.06925,
      "max_epss_percentile": 0.94408,
      "recommended_fixed_version": "2.33.0",
      "action_required": {
        "code": "PATCH_THIS_SPRINT",
        "priority": "P1_HIGH",
        "summary": "High patch priority: serious vulnerabilities (or several advisories) — schedule the upgrade in the current sprint.",
        "steps": [
          "Plan the upgrade to `recommended_fixed_version` in the current sprint.",
          "Check whether the vulnerable code path is reachable in your application.",
          "Re-run /v1/package-risk after upgrading to confirm the score drops."
        ]
      }
    },
    {
      "label": "ui-utils",
      "ecosystem": "npm",
      "package": "left-pad",
      "version": "1.3.0",
      "vulnerability_count": 0,
      "patch_priority_score": 0,
      "priority_band": "none",
      "ci_should_fail": false,
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev_count": 0,
      "ransomware_count": 0,
      "max_cvss": null,
      "max_epss": null,
      "max_epss_percentile": null,
      "recommended_fixed_version": null,
      "action_required": {
        "code": "NO_ACTION",
        "priority": "P4_NONE",
        "summary": "No known vulnerabilities for this exact package version in OSV.dev.",
        "steps": [
          "No action required for this version."
        ]
      }
    }
  ],
  "evidence": {
    "sources_checked": [
      "osv",
      "cisa_kev",
      "first_epss"
    ],
    "sources_failed": [],
    "source_errors": {},
    "partial": false,
    "osv_requests": 0,
    "kev_requests": 0,
    "epss_requests": 0,
    "osv_advisories_returned": 23,
    "unique_vulnerabilities": 18,
    "unique_cves": 18,
    "kev_catalog": {
      "version": "2026.12.22",
      "released": "2026-12-22T17:44:22.387Z",
      "count": 1863
    },
    "epss_date": "2026-12-22",
    "epss_requested": 18,
    "epss_returned": 18
  },
  "disclaimer": "Informational dependency-risk scoring only — not a guarantee of exploitability and not a substitute for your own security review. Sources: OSV.dev advisories, CISA KEV catalog, FIRST EPSS (public). Independent tool, not affiliated with OSV.dev, CISA or FIRST."
}
```

| Label | Package | Version | Score | Band | ci_should_fail | Fixed version |
| --- | --- | --- | --- | --- | --- | --- |
| api | org.apache.logging.log4j:log4j-core | 2.14.1 | 100 | critical_patch_now | True | 2.25.4 |
| frontend | lodash | 4.17.15 | 58 | high | False | 4.18.0 |
| legacy-bot | requests | 2.19.0 | 50 | high | False | 2.33.0 |
| ui-utils | left-pad | 1.3.0 | 0 | none | False | None |

## 7. POST /v1/kev/check — CISA KEV + FIRST EPSS for 4 CVEs

```bash
curl -X POST "$BASE_URL/v1/kev/check" -H "Content-Type: application/json" \
  -d '{"cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"]}'
```

Summary: `{
  "total": 4,
  "in_cisa_kev": 3,
  "known_ransomware_use": 2,
  "not_in_cisa_kev": 1,
  "with_epss": 4,
  "highest_epss": 0.99999,
  "highest_epss_cve": "CVE-2021-44228",
  "kev_share": 0.75,
  "sort_order": "kev_first_then_epss_desc"
}`

Response (full):

```json
{
  "api_version": "1.0.0",
  "service": "dependency-patch-priority",
  "endpoint": "kev_check",
  "request_id": "7e7e1a174943",
  "generated_at": "2026-12-22T23:15:32Z",
  "query": {
    "cve_ids": [
      "CVE-2021-44228",
      "CVE-2023-44487",
      "CVE-2024-23897",
      "CVE-2020-28500"
    ],
    "count": 4,
    "include_epss": true
  },
  "summary": {
    "total": 4,
    "in_cisa_kev": 3,
    "known_ransomware_use": 2,
    "not_in_cisa_kev": 1,
    "with_epss": 4,
    "highest_epss": 0.99999,
    "highest_epss_cve": "CVE-2021-44228",
    "kev_share": 0.75,
    "sort_order": "kev_first_then_epss_desc"
  },
  "results": [
    {
      "cve_id": "CVE-2021-44228",
      "in_cisa_kev": true,
      "known_ransomware_use": true,
      "kev": {
        "cve_id": "CVE-2021-44228",
        "vendor_project": "Apache",
        "product": "Log4j2",
        "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability",
        "date_added": "2021-12-10",
        "due_date": "2021-12-24",
        "required_action": "For all affected software assets for which updates exist, the only acceptable remediation actions are: 1) Apply updates; OR 2) remove affected assets from agency networks. Temporary mitigations using one of the measures provided at https://www.cisa.gov/uscert/ed-22-02-apache-log4j-recommended-mitig…",
        "short_description": "Apache Log4j2 contains a vulnerability where JNDI features do not protect against attacker-controlled JNDI-related endpoints, allowing for remote code execution.",
        "ransomware_use": "Known",
        "cwes": [
          "CWE-20",
          "CWE-400",
          "CWE-502"
        ]
      },
      "epss": 0.99999,
      "epss_percentile": 1.0,
      "epss_date": "2026-12-22",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    },
    {
      "cve_id": "CVE-2023-44487",
      "in_cisa_kev": true,
      "known_ransomware_use": false,
      "kev": {
        "cve_id": "CVE-2023-44487",
        "vendor_project": "IETF",
        "product": "HTTP/2",
        "vulnerability_name": "HTTP/2 Rapid Reset Attack Vulnerability",
        "date_added": "2023-10-10",
        "due_date": "2023-10-31",
        "required_action": "Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable.",
        "short_description": "HTTP/2 contains a rapid reset vulnerability that allows for a distributed denial-of-service attack (DDoS).",
        "ransomware_use": "Unknown",
        "cwes": [
          "CWE-400"
        ]
      },
      "epss": 0.99999,
      "epss_percentile": 0.99998,
      "epss_date": "2026-12-22",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-44487"
    },
    {
      "cve_id": "CVE-2024-23897",
      "in_cisa_kev": true,
      "known_ransomware_use": true,
      "kev": {
        "cve_id": "CVE-2024-23897",
        "vendor_project": "Jenkins",
        "product": "Jenkins Command Line Interface (CLI)",
        "vulnerability_name": "Jenkins Command Line Interface (CLI) Path Traversal Vulnerability",
        "date_added": "2024-08-19",
        "due_date": "2024-09-09",
        "required_action": "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
        "short_description": "Jenkins Command Line Interface (CLI) contains a path traversal vulnerability that allows attackers limited read access to certain files, which can lead to code execution.",
        "ransomware_use": "Known",
        "cwes": [
          "CWE-27"
        ]
      },
      "epss": 0.99999,
      "epss_percentile": 0.99995,
      "epss_date": "2026-12-22",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-23897"
    },
    {
      "cve_id": "CVE-2020-28500",
      "in_cisa_kev": false,
      "known_ransomware_use": false,
      "kev": null,
      "epss": 0.07424,
      "epss_percentile": 0.94731,
      "epss_date": "2026-12-22",
      "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2020-28500"
    }
  ],
  "evidence": {
    "sources_checked": [
      "cisa_kev",
      "first_epss"
    ],
    "sources_failed": [],
    "source_errors": {},
    "partial": false,
    "kev_requests": 0,
    "epss_requests": 1,
    "kev_catalog": {
      "version": "2026.12.22",
      "released": "2026-12-22T17:44:22.387Z",
      "count": 1863
    },
    "epss_date": "2026-12-22",
    "epss_requested": 4,
    "epss_returned": 4
  },
  "disclaimer": "Informational dependency-risk scoring only — not a guarantee of exploitability and not a substitute for your own security review. Sources: OSV.dev advisories, CISA KEV catalog, FIRST EPSS (public). Independent tool, not affiliated with OSV.dev, CISA or FIRST."
}
```

## 8. Error responses

`POST /v1/package-risk` with `{}` → HTTP 422:

```json
{
  "detail": [
    {
      "type": "missing",
      "loc": [
        "body",
        "ecosystem"
      ],
      "msg": "Field required",
      "input": {}
    },
    {
      "type": "missing",
      "loc": [
        "body",
        "package"
      ],
      "msg": "Field required",
      "input": {}
    },
    {
      "type": "missing",
      "loc": [
        "body",
        "version"
      ],
      "msg": "Field required",
      "input": {}
    }
  ]
}
```

`POST /v1/package-risk` with an unsupported ecosystem → HTTP 422:

```json
{
  "detail": "Unsupported ecosystem `commodore64`. Supported: Alpine, ConanCenter, Debian, GitHub Actions, Go, Hex, Maven, NuGet, Packagist, Pub, PyPI, RubyGems, SwiftURL, Ubuntu, crates.io, npm."
}
```

`POST /v1/kev/check` with an invalid CVE id → HTTP 422:

```json
{
  "detail": "Invalid CVE ID(s): NOT-A-CVE. Expected format CVE-YYYY-NNNN (e.g. CVE-2021-44228)."
}
```

`POST /v1/batch-audit` with `items: []` → HTTP 422:

```json
{
  "detail": [
    {
      "type": "too_short",
      "loc": [
        "body",
        "items"
      ],
      "msg": "List should have at least 1 item after validation, not 0",
      "input": [],
      "ctx": {
        "field_type": "List",
        "min_length": 1,
        "actual_length": 0
      }
    }
  ]
}
```

Validation failures return HTTP **422** (`detail` string or Pydantic error list); when `RAPIDAPI_PROXY_SECRET` is configured, a missing/invalid `X-RapidAPI-Proxy-Secret` returns **401**; if OSV.dev (package-risk / batch-audit) or both CISA KEV and FIRST EPSS (kev/check) fail, the API returns **503**.

## 9. Reproduce

```bash
cd monetization_2500/rapidapi-03-patch-priority
python3 -m pytest -q                  # 49 tests (44 mocked + 5 live)
python3 -m pytest -q -m 'not live'    # mocked only (offline)
uvicorn app.main:app --reload --port 8000
curl -s http://127.0.0.1:8000/health
curl -s -X POST http://127.0.0.1:8000/v1/package-risk \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}'
```
