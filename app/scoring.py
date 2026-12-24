"""Dependency patch-priority scoring engine (OSV + CISA KEV + FIRST EPSS).

Deterministic, auditable scoring:

    vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)

    patch_priority_score = min(100, round(
        top_vuln_priority + 0.20 * sum(other_vuln_priorities)
    ))

    bands: 0 none · 1–24 low · 25–49 medium · 50–74 high · 75–100 critical_patch_now

Advisories that describe the same vulnerability (e.g. a GHSA and a PYSEC entry
sharing one CVE alias, as OSV.dev returns for PyPI packages) are merged into one
record before scoring so a single CVE is never double-counted.
"""

from __future__ import annotations

import math
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .cvss import SEVERITY_CVSS_FALLBACK, cvss_v3_base_score, normalize_severity_label
from .sources import SourceClient, SourceError

SCORING_VERSION = "1.0"

CVSS_WEIGHT = 4.0          # CVSS base 0–10 -> 0–40 points
EPSS_WEIGHT = 30.0         # EPSS probability 0–1 -> 0–30 points
KEV_POINTS = 25.0          # listed in CISA KEV (known exploited in the wild)
RANSOMWARE_POINTS = 15.0   # KEV entry with Known-Ransomware-Campaign-Use = "Known"
ACCUMULATION_FACTOR = 0.20  # weight of every vulnerability after the top one
MAX_SCORE = 100.0
DEFAULT_CI_THRESHOLD = 75

BAND_CRITICAL = "critical_patch_now"
BAND_HIGH = "high"
BAND_MEDIUM = "medium"
BAND_LOW = "low"
BAND_NONE = "none"

PRIORITY_BANDS = [BAND_CRITICAL, BAND_HIGH, BAND_MEDIUM, BAND_LOW, BAND_NONE]

DISCLAIMER = (
    "Informational dependency-risk scoring only — not a guarantee of exploitability and not a substitute "
    "for your own security review. Sources: OSV.dev advisories, CISA KEV catalog, FIRST EPSS (public). "
    "Independent tool, not affiliated with OSV.dev, CISA or FIRST."
)

# Canonical ecosystem names accepted by OSV.dev (lower-cased key -> OSV name).
_ECOSYSTEMS: dict[str, str] = {
    "npm": "npm",
    "pypi": "PyPI",
    "go": "Go",
    "maven": "Maven",
    "crates.io": "crates.io",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
    "packagist": "Packagist",
    "pub": "Pub",
    "hex": "Hex",
    "swifturl": "SwiftURL",
    "conancenter": "ConanCenter",
    "github actions": "GitHub Actions",
    "debian": "Debian",
    "alpine": "Alpine",
    "ubuntu": "Ubuntu",
}
_DISTRO_ECOSYSTEMS: frozenset[str] = frozenset({"Debian", "Ubuntu", "Alpine"})

_ECOSYSTEM_ALIASES: dict[str, str] = {
    "python": "PyPI",
    "pip": "PyPI",
    "golang": "Go",
    "cargo": "crates.io",
    "rust": "crates.io",
    "gem": "RubyGems",
    "ruby": "RubyGems",
    "composer": "Packagist",
    "github-actions": "GitHub Actions",
    "github_actions": "GitHub Actions",
    "github-actions-workflow": "GitHub Actions",
    "swift": "SwiftURL",
    "conan": "ConanCenter",
    "dotnet": "NuGet",
}

_ACTIONS: dict[str, dict[str, Any]] = {
    BAND_CRITICAL: {
        "code": "PATCH_NOW",
        "priority": "P0_CRITICAL",
        "summary": (
            "Critical patch priority: a known-exploited (CISA KEV) or high-probability exploit path. "
            "Upgrade or remove the package immediately."
        ),
        "steps": [
            "Upgrade to `recommended_fixed_version` (or a later fixed release) and redeploy now.",
            "If no fixed version exists, apply the vendor mitigation or disable/remove the package.",
            "Re-run /v1/package-risk after upgrading; keep `ci_should_fail` blocks on until the score drops.",
        ],
    },
    BAND_HIGH: {
        "code": "PATCH_THIS_SPRINT",
        "priority": "P1_HIGH",
        "summary": "High patch priority: serious vulnerabilities (or several advisories) — schedule the upgrade in the current sprint.",
        "steps": [
            "Plan the upgrade to `recommended_fixed_version` in the current sprint.",
            "Check whether the vulnerable code path is reachable in your application.",
            "Re-run /v1/package-risk after upgrading to confirm the score drops.",
        ],
    },
    BAND_MEDIUM: {
        "code": "SCHEDULE_PATCH",
        "priority": "P2_MEDIUM",
        "summary": "Medium patch priority: vulnerabilities exist but no known exploitation signal — add to the normal patch backlog.",
        "steps": [
            "Add the upgrade to `recommended_fixed_version` to the next regular release.",
            "Monitor EPSS / KEV changes for the listed CVEs.",
        ],
    },
    BAND_LOW: {
        "code": "MONITOR",
        "priority": "P3_LOW",
        "summary": "Low patch priority: low-severity advisories only — track them and patch with routine maintenance.",
        "steps": [
            "Track the advisories; upgrade with routine dependency maintenance.",
            "No emergency change required.",
        ],
    },
    BAND_NONE: {
        "code": "NO_ACTION",
        "priority": "P4_NONE",
        "summary": "No known vulnerabilities for this exact package version in OSV.dev.",
        "steps": ["No action required for this version."],
    },
}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CVE_FIND_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Version syntax accepted per ecosystem (invalid versions are rejected with HTTP 422).
_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_VERSION_PATTERNS: dict[str, re.Pattern[str]] = {
    "npm": _SEMVER_RE,
    "crates.io": _SEMVER_RE,
    "Pub": _SEMVER_RE,
    "SwiftURL": _SEMVER_RE,
    "PyPI": re.compile(
        r"^\d+(?:\.\d+)*(?:[._-]?(?:a|b|rc|alpha|beta|c|pre|preview|post|rev|r|dev)\d*)*"
        r"(?:\+[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?$",
        re.IGNORECASE,
    ),
    "Go": re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$"),
    "Maven": re.compile(r"^\d+(?:\.\d+)+(?:[-.][0-9A-Za-z_-]+)*$"),
    "RubyGems": re.compile(r"^\d+(?:\.\d+)*(?:[.-][0-9A-Za-z]+)*$"),
    "NuGet": re.compile(r"^\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?$"),
    "Packagist": re.compile(r"^v?\d+(?:\.\d+)*(?:[-.][0-9A-Za-z.-]+)?$"),
    "Hex": re.compile(r"^\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.-]+)?$"),
    "ConanCenter": re.compile(r"^\d+(?:\.\d+)*(?:[-.][0-9A-Za-z.-]+)?$"),
    "GitHub Actions": re.compile(r"^v?\d+(?:\.\d+)*$"),
}
_DISTRO_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+~:_!-]*$")
_GENERIC_VERSION_RE = re.compile(r"^v?\d[0-9A-Za-z.+~:_!-]*$")
_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
_WS_RE = re.compile(r"\s+")


class InputError(ValueError):
    """Invalid request input (mapped to HTTP 422)."""


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def truncate_text(value: Any, limit: int) -> str:
    text = _WS_RE.sub(" ", str(value or "")).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def round_half_up(value: float, digits: int = 0) -> float:
    factor = 10 ** digits
    return math.floor(value * factor + 0.5) / factor


def split_ecosystem(value: Any, prefix: str = "") -> tuple[str, str]:
    """Normalize ``Debian:12`` / ``Ubuntu:22.04`` / ``Alpine:v3.19`` into (canonical ecosystem, release)."""
    text = str(value or "").strip()
    if not text:
        raise InputError(f"{prefix}ecosystem is required.")
    base, _, release = text.partition(":")
    key = base.strip().lower()
    canonical = _ECOSYSTEMS.get(key) or _ECOSYSTEM_ALIASES.get(key)
    if canonical is None:
        supported = ", ".join(sorted(set(_ECOSYSTEMS.values())))
        raise InputError(f"{prefix}Unsupported ecosystem `{text}`. Supported: {supported}.")
    return canonical, release.strip()


def normalize_ecosystem(value: Any, prefix: str = "") -> str:
    canonical, _release = split_ecosystem(value, prefix=prefix)
    return canonical


def _normalize_release(ecosystem: str, release: str | None) -> str:
    rel = str(release or "").strip()
    if not rel:
        return ""
    if rel.lower().startswith(ecosystem.lower() + ":"):
        rel = rel.split(":", 1)[1].strip()
    if ecosystem == "Alpine" and rel and not rel.lower().startswith("v"):
        rel = "v" + rel
    return rel


def _infer_release(ecosystem: str, version: str) -> str:
    if ecosystem == "Debian":
        m = re.search(r"\+deb(\d+)", version)
        return m.group(1) if m else ""
    if ecosystem == "Ubuntu":
        m = re.search(r"ubuntu(\d+(?:\.\d+)?)", version, re.IGNORECASE)
        return m.group(1) if m else ""
    return ""


def osv_ecosystem(ecosystem: str, release: str | None = "") -> str:
    """Ecosystem string sent to OSV.dev: distro releases are part of the ecosystem name there."""
    if ecosystem in _DISTRO_ECOSYSTEMS and release:
        return f"{ecosystem}:{release}"
    return ecosystem


def validate_version(ecosystem: str, version: str, prefix: str = "") -> None:
    """Reject version strings that are not valid for the ecosystem (HTTP 422)."""
    v = str(version or "").strip()
    if ecosystem in _DISTRO_ECOSYSTEMS:
        ok = bool(_DISTRO_VERSION_RE.match(v))
    else:
        rx = _VERSION_PATTERNS.get(ecosystem) or _GENERIC_VERSION_RE
        ok = bool(rx.match(v))
    if not ok:
        raise InputError(
            f"{prefix}version `{v}` is not a valid {ecosystem} version"
            + (" (for example `4.17.15`)." if ecosystem not in _DISTRO_ECOSYSTEMS else " (must start with a digit, e.g. `2.31-13+deb11u5`).")
        )


def version_key(version: str) -> tuple:
    """Best-effort natural version sort key (numeric segments compared as ints)."""
    tokens = _TOKEN_RE.findall(str(version))
    if not tokens:
        return ((1, str(version).lower()),)
    return tuple((0, int(t)) if t.isdigit() else (1, t.lower()) for t in tokens)


def band_for_score(score: float | None) -> str:
    if score is None or score <= 0:
        return BAND_NONE
    if score >= 75:
        return BAND_CRITICAL
    if score >= 50:
        return BAND_HIGH
    if score >= 25:
        return BAND_MEDIUM
    return BAND_LOW


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return None


def action_for_band(band: str) -> dict[str, Any]:
    action = _ACTIONS.get(band, _ACTIONS[BAND_NONE])
    return {
        "code": action["code"],
        "priority": action["priority"],
        "summary": action["summary"],
        "steps": list(action["steps"]),
    }


def scoring_model() -> dict[str, Any]:
    return {
        "scoring_version": SCORING_VERSION,
        "vuln_priority_formula": (
            "min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)"
        ),
        "package_score_formula": (
            "min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))"
        ),
        "cvss_weight": CVSS_WEIGHT,
        "epss_weight": EPSS_WEIGHT,
        "kev_points": KEV_POINTS,
        "ransomware_points": RANSOMWARE_POINTS,
        "accumulation_factor": ACCUMULATION_FACTOR,
        "max_score": MAX_SCORE,
        "priority_bands": {
            "critical_patch_now": "75-100",
            "high": "50-74",
            "medium": "25-49",
            "low": "1-24",
            "none": "0",
        },
        "recommended_fixed_version": (
            "lowest safe upgrade target that clears every matched advisory, chosen per major.minor release "
            "branch (a newer branch is used only when the current branch has no fix for an advisory); "
            "for Debian/Ubuntu/Alpine only the requested release is matched"
        ),
        "cvss_source_fallbacks": {
            "cvss_v3_vector": "official CVSS v3.0 / v3.1 base score computed from the vector",
            "database_specific_severity": (
                "CVSS-equivalent from the advisory severity label "
                "(CRITICAL 9.5 / HIGH 8.0 / MODERATE 5.5 / LOW 3.0) — used when only a CVSS v4 "
                "vector or no vector is supplied by OSV"
            ),
        },
    }


# --------------------------------------------------------------------------- #
# OSV advisory normalization
# --------------------------------------------------------------------------- #
def extract_cvss(vuln: dict[str, Any]) -> dict[str, Any]:
    """Pick the highest CVSS v3 base score, else the advisory severity label."""
    best: tuple[float, str] | None = None
    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        stype = str(sev.get("type") or "").upper()
        vector = str(sev.get("score") or "")
        if stype in ("CVSS_V3", "CVSS_V30", "CVSS_V31") or vector.upper().startswith("CVSS:3"):
            score = cvss_v3_base_score(vector)
            if score is not None and (best is None or score > best[0]):
                best = (score, vector)
    if best is not None:
        return {"cvss_score": best[0], "cvss_vector": best[1], "cvss_source": "cvss_v3_vector"}

    raw_label = (vuln.get("database_specific") or {}).get("severity")
    label = normalize_severity_label(raw_label)
    if label is not None:
        upper = str(raw_label).strip().upper()
        return {
            "cvss_score": SEVERITY_CVSS_FALLBACK.get(upper),
            "cvss_vector": None,
            "cvss_source": "database_specific_severity",
        }
    return {"cvss_score": None, "cvss_vector": None, "cvss_source": None}


def _affected_ecosystem_matches(pe: str, ecosystem: str, release: str | None) -> bool:
    """Does an affected[].package.ecosystem belong to the requested ecosystem (and distro release)?"""
    pe_l = str(pe or "").lower()
    eco_l = ecosystem.lower()
    if not pe_l:
        return True
    if ecosystem in _DISTRO_ECOSYSTEMS:
        if not release:
            return pe_l == eco_l or pe_l.startswith(eco_l + ":")
        rel_l = str(release).lower()
        prefix = f"{eco_l}:{rel_l}"
        return pe_l == prefix or pe_l.startswith(prefix + ":")
    return pe_l == eco_l


def _affected_matches(aff: dict[str, Any], ecosystem: str, package: str, release: str | None) -> bool:
    pkg = aff.get("package") or {}
    pe = str(pkg.get("ecosystem") or "")
    pn = str(pkg.get("name") or "").lower()
    if pn and pn != package.lower():
        return False
    return _affected_ecosystem_matches(pe, ecosystem, release)


def _cve_ids_of(vuln: dict[str, Any]) -> list[str]:
    """CVE IDs from aliases, the OSV `upstream` field, or the ID itself (DEBIAN-CVE-…, UBUNTU-CVE-…)."""
    ids: set[str] = set()
    for src in (vuln.get("aliases") or [], vuln.get("upstream") or []):
        if isinstance(src, str):
            src = [src]
        for a in src or []:
            for m in _CVE_FIND_RE.finditer(str(a)):
                ids.add(m.group(0).upper())
    for m in _CVE_FIND_RE.finditer(str(vuln.get("id") or "")):
        ids.add(m.group(0).upper())
    return sorted(ids)


def collect_fixed_versions(
    vuln: dict[str, Any], ecosystem: str, package: str, release: str | None = None
) -> list[str]:
    """Fixed versions published in OSV affected ranges for this package/release (GIT hashes skipped)."""
    out: set[str] = set()
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        if not _affected_matches(aff, ecosystem, package, release):
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            if str(rng.get("type") or "").upper() == "GIT":
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    out.add(str(ev["fixed"]))
    return sorted(out, key=version_key)


def _pick_primary(group: list[dict[str, Any]]) -> dict[str, Any]:
    def key(v: dict[str, Any]) -> tuple:
        cv = extract_cvss(v)
        return (
            1 if cv["cvss_source"] == "cvss_v3_vector" else 0,
            1 if cv["cvss_score"] is not None else 0,
            1 if str(v.get("id", "")).startswith("GHSA-") else 0,
            len(str(v.get("summary") or "")),
        )

    return max(group, key=key)


def merge_advisories(
    raw_vulns: list[dict[str, Any]], ecosystem: str, package: str, release: str | None = None
) -> list[dict[str, Any]]:
    """Group OSV records that describe the same vulnerability (by CVE) and merge them.

    For distro ecosystems only the affected entries for the requested release (and package) are used,
    so a Debian:12 record is never matched to a Debian 11 version and its fixed version comes from
    that release's range.
    """
    if ecosystem in _DISTRO_ECOSYSTEMS:
        scoped: list[dict[str, Any]] = []
        for vuln in raw_vulns:
            if not isinstance(vuln, dict) or not vuln.get("id"):
                continue
            affs = [
                a for a in (vuln.get("affected") or [])
                if isinstance(a, dict) and _affected_matches(a, ecosystem, package, release)
            ]
            if not affs:
                continue
            v2 = dict(vuln)
            v2["affected"] = affs
            scoped.append(v2)
        raw_vulns = scoped

    groups: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for vuln in raw_vulns:
        if not isinstance(vuln, dict) or not vuln.get("id"):
            continue
        cves = _cve_ids_of(vuln)
        key = cves[0] if cves else str(vuln["id"])
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(vuln)

    merged: list[dict[str, Any]] = []
    for key in order:
        group = groups[key]
        primary = _pick_primary(group)
        ids = sorted({str(v.get("id")) for v in group if v.get("id")})
        cves = sorted({c for v in group for c in _cve_ids_of(v)})
        aliases = sorted({str(a) for v in group for a in (v.get("aliases") or [])})

        best_cv: dict[str, Any] = {"cvss_score": None, "cvss_vector": None, "cvss_source": None}
        for v in group:
            cv = extract_cvss(v)
            if cv["cvss_score"] is not None and (
                best_cv["cvss_score"] is None or cv["cvss_score"] > best_cv["cvss_score"]
            ):
                best_cv = cv
            elif best_cv["cvss_score"] is None and cv["cvss_score"] is None and cv["cvss_source"] and not best_cv["cvss_source"]:
                best_cv = cv

        label = None
        for v in [primary] + group:
            label = normalize_severity_label((v.get("database_specific") or {}).get("severity"))
            if label:
                break
        if label is None:
            label = severity_from_cvss(best_cv["cvss_score"])

        fixed = sorted(
            {f for v in group for f in collect_fixed_versions(v, ecosystem, package, release)},
            key=version_key,
        )
        summary = next((str(v.get("summary")).strip() for v in [primary] + group if v.get("summary")), "")
        details = next((str(v.get("details")).strip() for v in [primary] + group if v.get("details")), "")
        published = min([str(v.get("published")) for v in group if v.get("published")] or [""]) or None
        modified = max([str(v.get("modified")) for v in group if v.get("modified")] or [""]) or None

        refs: list[str] = []
        seen: set[str] = set()
        for v in [primary] + group:
            for ref in v.get("references") or []:
                if isinstance(ref, dict) and ref.get("url") and ref["url"] not in seen:
                    seen.add(ref["url"])
                    refs.append(str(ref["url"]))

        cwes = sorted(
            {str(c) for v in group for c in ((v.get("database_specific") or {}).get("cwe_ids") or [])}
        )

        merged.append(
            {
                "id": str(primary["id"]),
                "advisory_ids": ids,
                "cve_ids": cves,
                "aliases": aliases,
                "summary": truncate_text(summary, 300),
                "details": truncate_text(details, 500),
                "severity": label,
                "cvss_score": best_cv["cvss_score"],
                "cvss_vector": best_cv["cvss_vector"],
                "cvss_source": best_cv["cvss_source"],
                "fixed_versions": fixed,
                "published": published,
                "modified": modified,
                "references": refs[:5],
                "cwes": cwes[:8],
                "osv_url": f"https://osv.dev/vulnerability/{primary['id']}",
                "nvd_url": (f"https://nvd.nist.gov/vuln/detail/{cves[0]}" if cves else None),
            }
        )
    return merged


# --------------------------------------------------------------------------- #
# Per-vulnerability scoring
# --------------------------------------------------------------------------- #
def score_advisory(
    rec: dict[str, Any],
    epss_map: dict[str, dict[str, Any]] | None,
    kev_index: dict[str, dict[str, Any]] | None,
) -> dict[str, Any]:
    cves = rec["cve_ids"]

    epss: float | None = None
    percentile: float | None = None
    epss_date: str | None = None
    if epss_map:
        for cve in cves:
            row = epss_map.get(cve)
            if row and (epss is None or row["epss"] > epss):
                epss = row["epss"]
                percentile = row["percentile"]
                epss_date = row.get("date")

    in_kev: bool | None = None
    ransomware: bool | None = None
    kev: dict[str, Any] | None = None
    if kev_index is not None:
        in_kev = False
        ransomware = False
        for cve in cves:
            entry = kev_index.get(cve)
            if not entry:
                continue
            in_kev = True
            raw_rw = str(entry.get("knownRansomwareCampaignUse") or "")
            if raw_rw.strip().lower() == "known":
                ransomware = True
            if kev is None:
                kev = {
                    "cve_id": cve,
                    "vendor_project": entry.get("vendorProject"),
                    "product": entry.get("product"),
                    "vulnerability_name": entry.get("vulnerabilityName"),
                    "date_added": entry.get("dateAdded"),
                    "due_date": entry.get("dueDate"),
                    "required_action": truncate_text(entry.get("requiredAction"), 300),
                    "ransomware_use": raw_rw or None,
                    "cwes": entry.get("cwes") or [],
                }

    cvss = rec["cvss_score"]
    cvss_pts = round_half_up((cvss or 0.0) * CVSS_WEIGHT, 1)
    epss_pts = round_half_up((epss or 0.0) * EPSS_WEIGHT, 1)
    kev_pts = KEV_POINTS if in_kev else 0.0
    ransom_pts = RANSOMWARE_POINTS if ransomware else 0.0
    raw = cvss_pts + epss_pts + kev_pts + ransom_pts
    priority = round_half_up(min(MAX_SCORE, raw), 1)

    return {
        **rec,
        "epss": epss,
        "epss_percentile": percentile,
        "epss_date": epss_date,
        "in_cisa_kev": in_kev,
        "known_ransomware_use": ransomware,
        "kev": kev,
        "priority_score": priority,
        "priority_band": band_for_score(priority),
        "priority_components": {
            "cvss": cvss_pts,
            "epss": epss_pts,
            "cisa_kev": kev_pts,
            "ransomware": ransom_pts,
            "raw_total": round_half_up(raw, 1),
        },
    }


def public_advisory(a: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": a["id"],
        "advisory_ids": a["advisory_ids"],
        "cve_ids": a["cve_ids"],
        "summary": a["summary"],
        "severity": a["severity"],
        "cvss_score": a["cvss_score"],
        "cvss_vector": a["cvss_vector"],
        "cvss_source": a["cvss_source"],
        "epss": a["epss"],
        "epss_percentile": a["epss_percentile"],
        "in_cisa_kev": a["in_cisa_kev"],
        "known_ransomware_use": a["known_ransomware_use"],
        "kev": a["kev"],
        "fixed_versions": a["fixed_versions"],
        "priority_score": a["priority_score"],
        "priority_band": a["priority_band"],
        "priority_components": a["priority_components"],
        "published": a["published"],
        "osv_url": a["osv_url"],
        "nvd_url": a["nvd_url"],
        "references": a["references"],
        "cwes": a["cwes"],
    }


# --------------------------------------------------------------------------- #
# Core orchestration
# --------------------------------------------------------------------------- #
def _branch_of(version: str) -> tuple[int, int] | None:
    nums: list[int] = []
    for tk in _TOKEN_RE.findall(str(version)):
        if tk.isdigit():
            nums.append(int(tk))
            if len(nums) == 2:
                break
        else:
            break
    if len(nums) >= 2:
        return (nums[0], nums[1])
    if len(nums) == 1:
        return (nums[0], 0)
    return None


def recommend_fixed_version(current_version: str, advisories: list[dict[str, Any]], ecosystem: str) -> str | None:
    """Lowest safe upgrade target that clears every advisory, per release branch.

    ---
    Semver-style ecosystems: every major.minor branch is scored separately. A branch is viable when
    each advisory either has a fix inside that branch or was already fixed below the branch (so any
    version of the branch includes the fix). The branch candidate is the highest of the per-advisory
    first fixes; the lowest viable branch candidate wins (e.g. Django 4.2.0 -> 5.2.19, not 6.1.3).
    Distro ecosystems: one release line, so the target is the highest of the per-advisory first fixes
    for that release.
    """
    current_key = version_key(current_version)
    fix_sets: list[list[str]] = []
    for a in advisories:
        fixes = [str(f) for f in (a.get("fixed_versions") or []) if version_key(str(f)) > current_key]
        if not fixes:
            return None
        fix_sets.append(fixes)
    if not fix_sets:
        return None

    if ecosystem in _DISTRO_ECOSYSTEMS:
        return max((min(fixes, key=version_key) for fixes in fix_sets), key=version_key)

    branch_bases: set[tuple[int, int]] = set()
    for fixes in fix_sets:
        for f in fixes:
            b = _branch_of(f)
            if b is not None:
                branch_bases.add(b)

    candidates: list[str] = []
    for b in sorted(branch_bases):
        base_key = version_key(f"{b[0]}.{b[1]}.0")
        required: list[str] = []
        viable = True
        for fixes in fix_sets:
            in_branch = [f for f in fixes if _branch_of(f) == b]
            if in_branch:
                required.append(min(in_branch, key=version_key))
            elif all(version_key(f) < base_key for f in fixes):
                continue  # already fixed before this branch (forward-included)
            else:
                viable = False
                break
        if viable and required:
            candidates.append(max(required, key=version_key))
    if candidates:
        return min(candidates, key=version_key)
    # No single branch clears every advisory: fall back to the highest fix overall.
    all_fixes = [f for fixes in fix_sets for f in fixes]
    return max(all_fixes, key=version_key)


def _normalize_item(raw: dict[str, Any], index: int | None = None) -> dict[str, Any]:
    prefix = f"items[{index}]." if index is not None else ""
    eco_raw = str(raw.get("ecosystem") or "").strip()
    pkg_raw = str(raw.get("package") or "").strip()
    ver_raw = str(raw.get("version") or "").strip()
    if not eco_raw:
        raise InputError(f"{prefix}ecosystem is required.")
    if not pkg_raw:
        raise InputError(f"{prefix}package is required.")
    if not ver_raw:
        raise InputError(f"{prefix}version is required.")
    if len(pkg_raw) > 200:
        raise InputError(f"{prefix}package is too long (max 200 characters).")
    if len(ver_raw) > 80:
        raise InputError(f"{prefix}version is too long (max 80 characters).")
    if _WS_RE.search(pkg_raw):
        raise InputError(f"{prefix}package must not contain whitespace.")
    if _WS_RE.search(ver_raw):
        raise InputError(f"{prefix}version must not contain whitespace.")
    ecosystem, eco_release = split_ecosystem(eco_raw, prefix=prefix)
    validate_version(ecosystem, ver_raw, prefix=prefix)
    release = ""
    if ecosystem in _DISTRO_ECOSYSTEMS:
        raw_release = raw.get("release")
        release = _normalize_release(ecosystem, str(raw_release) if raw_release is not None and str(raw_release).strip() else eco_release)
        if not release:
            release = _infer_release(ecosystem, ver_raw)
        if not release:
            hint = {"Debian": "Debian:12", "Ubuntu": "Ubuntu:22.04", "Alpine": "Alpine:v3.19"}[ecosystem]
            raise InputError(
                f"{prefix}release is required for {ecosystem} packages: pass `release` (for example \"12\") "
                f"or put it in the ecosystem (for example `{hint}`)."
            )
    label = raw.get("label")
    return {
        "label": (str(label).strip()[:80] if label is not None and str(label).strip() else None),
        "ecosystem": ecosystem,
        "release": release or None,
        "package": pkg_raw,
        "version": ver_raw,
    }


def _first_purl(raw_vulns: list[dict[str, Any]], package: str) -> str | None:
    pkg_l = package.lower()
    for v in raw_vulns:
        for aff in v.get("affected") or []:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package") or {}
            if str(pkg.get("name") or "").lower() == pkg_l and pkg.get("purl"):
                return str(pkg["purl"])
    return None


def _evaluate_one(
    item: dict[str, Any],
    raw_vulns: list[dict[str, Any]],
    merged: list[dict[str, Any]],
    epss_map: dict[str, dict[str, Any]],
    kev_index: dict[str, dict[str, Any]] | None,
    ci_threshold: int,
    max_vulnerabilities: int,
    include_vulnerabilities: bool,
) -> dict[str, Any]:
    advisories = [score_advisory(rec, epss_map, kev_index) for rec in merged]
    advisories.sort(key=lambda a: (a["priority_score"], a["cvss_score"] or 0.0, a["id"]), reverse=True)

    scores = [a["priority_score"] for a in advisories]
    top = scores[0] if scores else 0.0
    others = scores[1:]
    raw_total = top + ACCUMULATION_FACTOR * sum(others)
    final_score = int(round_half_up(min(MAX_SCORE, raw_total))) if advisories else 0
    band = band_for_score(final_score)
    ci_should_fail = final_score >= ci_threshold

    kev_available = kev_index is not None
    in_kev = None if not kev_available else any(bool(a["in_cisa_kev"]) for a in advisories)
    ransom = None if not kev_available else any(bool(a["known_ransomware_use"]) for a in advisories)
    kev_count = sum(1 for a in advisories if a["in_cisa_kev"]) if kev_available else 0
    ransom_count = sum(1 for a in advisories if a["known_ransomware_use"]) if kev_available else 0

    cvss_vals = [a["cvss_score"] for a in advisories if a["cvss_score"] is not None]
    epss_vals = [a["epss"] for a in advisories if a["epss"] is not None]
    pct_vals = [a["epss_percentile"] for a in advisories if a["epss_percentile"] is not None]
    max_cvss = max(cvss_vals) if cvss_vals else None
    max_epss = max(epss_vals) if epss_vals else None
    max_pct = max(pct_vals) if pct_vals else None

    fixed_all = sorted({f for a in advisories for f in a["fixed_versions"]}, key=version_key)
    recommended = recommend_fixed_version(item["version"], advisories, item["ecosystem"]) if advisories else None
    if recommended is None and fixed_all and advisories:
        # one or more advisories have no fix yet: keep the highest known fix but say so
        recommended = fixed_all[-1]

    if include_vulnerabilities and max_vulnerabilities > 0:
        vulns_out = [public_advisory(a) for a in advisories[:max_vulnerabilities]]
    else:
        vulns_out = []
    truncated = bool(include_vulnerabilities and len(advisories) > len(vulns_out))

    top_payload = None
    if advisories:
        t = advisories[0]
        top_payload = {
            "id": t["id"],
            "cve_ids": t["cve_ids"],
            "priority_score": t["priority_score"],
            "priority_band": t["priority_band"],
            "priority_components": t["priority_components"],
            "in_cisa_kev": t["in_cisa_kev"],
            "known_ransomware_use": t["known_ransomware_use"],
        }

    action = action_for_band(band)
    return {
        "label": item.get("label"),
        "ecosystem": item["ecosystem"],
        "release": item.get("release"),
        "package": item["package"],
        "version": item["version"],
        "purl": _first_purl(raw_vulns, item["package"]),
        "patch_priority_score": final_score,
        "priority_band": band,
        "ci_should_fail": ci_should_fail,
        "ci_threshold": ci_threshold,
        "action_required": action,
        "vulnerability_count": len(advisories),
        "advisory_count_raw": len(raw_vulns),
        "in_cisa_kev": in_kev,
        "known_ransomware_use": ransom,
        "kev_count": kev_count,
        "ransomware_count": ransom_count,
        "max_cvss": max_cvss,
        "max_epss": max_epss,
        "max_epss_percentile": max_pct,
        "fixed_versions": fixed_all,
        "recommended_fixed_version": recommended,
        "vulnerabilities": vulns_out,
        "vulnerabilities_truncated": truncated,
        "risk_breakdown": {
            "formula": (
                "vuln_priority = min(100, cvss*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use); "
                "patch_priority_score = min(100, round(top_vuln_priority + 0.20 * sum(other_vuln_priorities)))"
            ),
            "top_vulnerability": top_payload,
            "top_vuln_points": round_half_up(top, 1),
            "other_vulnerabilities_points_sum": round_half_up(sum(others), 1),
            "accumulation_factor": ACCUMULATION_FACTOR,
            "raw_total": round_half_up(raw_total, 1),
            "final_score": final_score,
            "score_capped": raw_total > MAX_SCORE,
            "scoring_model": scoring_model(),
        },
    }


def analyze_packages(
    sc: SourceClient,
    items: list[dict[str, Any]],
    *,
    ci_threshold: int = DEFAULT_CI_THRESHOLD,
    max_vulnerabilities: int = 20,
    include_vulnerabilities: bool = True,
    index_items: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Audit one or more package@version items against OSV, CISA KEV and FIRST EPSS."""
    normalized = [
        _normalize_item(item, i if index_items else None) for i, item in enumerate(items)
    ]

    # 1. OSV.dev — one query per unique package@version (cached per key)
    keys = list(
        dict.fromkeys((n["ecosystem"], n.get("release") or "", n["package"], n["version"]) for n in normalized)
    )
    raw_by_key: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    if len(keys) == 1:
        raw_by_key[keys[0]] = sc.osv_query(keys[0][0], keys[0][2], keys[0][3], keys[0][1] or None)
    else:
        with ThreadPoolExecutor(max_workers=min(4, len(keys))) as pool:
            futures = {k: pool.submit(sc.osv_query, k[0], k[2], k[3], k[1] or None) for k in keys}
            for k in keys:
                raw_by_key[k] = futures[k].result()

    merged_by_key = {k: merge_advisories(raw_by_key[k], k[0], k[2], k[1] or None) for k in keys}

    # 2. CISA KEV catalog (shared; degrade gracefully when unavailable)
    sources_failed: list[str] = []
    source_errors: dict[str, str] = {}
    kev_catalog: dict[str, Any] | None = None
    kev_index: dict[str, dict[str, Any]] | None = None
    try:
        kev_catalog = sc.kev_catalog()
        kev_index = kev_catalog["by_cve"]
    except SourceError as exc:
        sources_failed.append("cisa_kev")
        source_errors["cisa_kev"] = str(exc)

    # 3. FIRST EPSS — one batched lookup for every CVE across all items
    all_cves = sorted({c for k in keys for m in merged_by_key[k] for c in m["cve_ids"]})
    epss_map: dict[str, dict[str, Any]] = {}
    if all_cves:
        try:
            epss_map = sc.epss_lookup(all_cves)
        except SourceError as exc:
            sources_failed.append("first_epss")
            source_errors["first_epss"] = str(exc)

    epss_dates = [str(v.get("date")) for v in epss_map.values() if v.get("date")]
    epss_date = max(epss_dates) if epss_dates else None

    evaluations = [
        _evaluate_one(
            n,
            raw_by_key[(n["ecosystem"], n.get("release") or "", n["package"], n["version"])],
            merged_by_key[(n["ecosystem"], n.get("release") or "", n["package"], n["version"])],
            epss_map,
            kev_index,
            ci_threshold,
            max_vulnerabilities,
            include_vulnerabilities,
        )
        for n in normalized
    ]

    evidence = {
        "sources_checked": ["osv", "cisa_kev", "first_epss"],
        "sources_failed": sources_failed,
        "source_errors": source_errors,
        "partial": bool(sources_failed),
        "osv_requests": sc.osv_requests,
        "kev_requests": sc.kev_requests,
        "epss_requests": sc.epss_requests,
        "osv_advisories_returned": sum(len(raw_by_key[k]) for k in keys),
        "unique_vulnerabilities": sum(len(merged_by_key[k]) for k in keys),
        "unique_cves": len(all_cves),
        "kev_catalog": (
            {
                "version": kev_catalog.get("catalog_version"),
                "released": kev_catalog.get("date_released"),
                "count": kev_catalog.get("count"),
            }
            if kev_catalog
            else None
        ),
        "epss_date": epss_date,
        "epss_requested": len(all_cves) if "first_epss" not in sources_failed else 0,
        "epss_returned": len(epss_map),
    }
    return evaluations, evidence


def package_risk_core(
    sc: SourceClient,
    *,
    ecosystem: str,
    package: str,
    version: str,
    release: str | None = None,
    ci_threshold: int = DEFAULT_CI_THRESHOLD,
    include_vulnerabilities: bool = True,
    max_vulnerabilities: int = 20,
) -> dict[str, Any]:
    evaluations, evidence = analyze_packages(
        sc,
        [{"ecosystem": ecosystem, "package": package, "version": version, "release": release}],
        ci_threshold=ci_threshold,
        max_vulnerabilities=max_vulnerabilities,
        include_vulnerabilities=include_vulnerabilities,
    )
    ev = evaluations[0]
    payload = {k: v for k, v in ev.items() if k != "label"}
    payload["query"] = {
        "ecosystem": ev["ecosystem"],
        "release": ev.get("release"),
        "package": ev["package"],
        "version": ev["version"],
        "ci_threshold": ci_threshold,
        "include_vulnerabilities": include_vulnerabilities,
        "max_vulnerabilities": max_vulnerabilities,
    }
    payload["evidence"] = evidence
    payload["disclaimer"] = DISCLAIMER
    return payload


def _compact_result(ev: dict[str, Any], include_vulnerabilities: bool) -> dict[str, Any]:
    item: dict[str, Any] = {
        "label": ev["label"],
        "ecosystem": ev["ecosystem"],
        "release": ev.get("release"),
        "package": ev["package"],
        "version": ev["version"],
        "vulnerability_count": ev["vulnerability_count"],
        "patch_priority_score": ev["patch_priority_score"],
        "priority_band": ev["priority_band"],
        "ci_should_fail": ev["ci_should_fail"],
        "in_cisa_kev": ev["in_cisa_kev"],
        "known_ransomware_use": ev["known_ransomware_use"],
        "kev_count": ev["kev_count"],
        "ransomware_count": ev["ransomware_count"],
        "max_cvss": ev["max_cvss"],
        "max_epss": ev["max_epss"],
        "max_epss_percentile": ev["max_epss_percentile"],
        "recommended_fixed_version": ev["recommended_fixed_version"],
        "action_required": ev["action_required"],
    }
    if include_vulnerabilities:
        item["vulnerabilities"] = ev["vulnerabilities"]
        item["vulnerabilities_truncated"] = ev["vulnerabilities_truncated"]
    return item


def batch_audit_core(
    sc: SourceClient,
    *,
    items: list[dict[str, Any]],
    ci_threshold: int = DEFAULT_CI_THRESHOLD,
    include_vulnerabilities: bool = False,
    max_vulnerabilities: int = 3,
) -> dict[str, Any]:
    evaluations, evidence = analyze_packages(
        sc,
        items,
        ci_threshold=ci_threshold,
        max_vulnerabilities=max_vulnerabilities,
        include_vulnerabilities=include_vulnerabilities,
        index_items=True,
    )

    ordered = sorted(
        evaluations,
        key=lambda ev: (ev["patch_priority_score"], ev["vulnerability_count"], ev["package"].lower()),
        reverse=True,
    )
    results = [_compact_result(ev, include_vulnerabilities) for ev in ordered]

    band_counts = {band: 0 for band in PRIORITY_BANDS}
    for ev in evaluations:
        band_counts[ev["priority_band"]] += 1

    worst = ordered[0] if ordered else None
    summary = {
        "total": len(evaluations),
        "with_vulnerabilities": sum(1 for ev in evaluations if ev["vulnerability_count"] > 0),
        "no_vulnerabilities": sum(1 for ev in evaluations if ev["vulnerability_count"] == 0),
        "bands": band_counts,
        "ci_should_fail": any(ev["ci_should_fail"] for ev in evaluations),
        "ci_threshold": ci_threshold,
        "packages_to_patch": sum(1 for ev in evaluations if ev["ci_should_fail"]),
        "highest_score": worst["patch_priority_score"] if worst else 0,
        "worst_package": (
            {
                "label": worst["label"],
                "ecosystem": worst["ecosystem"],
                "package": worst["package"],
                "version": worst["version"],
                "patch_priority_score": worst["patch_priority_score"],
                "priority_band": worst["priority_band"],
            }
            if worst and worst["vulnerability_count"] > 0
            else None
        ),
        "kev_packages": sum(1 for ev in evaluations if ev["in_cisa_kev"]),
        "ransomware_packages": sum(1 for ev in evaluations if ev["known_ransomware_use"]),
        "total_vulnerabilities": sum(ev["vulnerability_count"] for ev in evaluations),
    }

    return {
        "query": {
            "item_count": len(items),
            "ci_threshold": ci_threshold,
            "include_vulnerabilities": include_vulnerabilities,
            "max_vulnerabilities": max_vulnerabilities,
        },
        "summary": summary,
        "results": results,
        "evidence": evidence,
        "disclaimer": DISCLAIMER,
    }


def _normalize_cve_list(raw: Any) -> list[str]:
    if isinstance(raw, str):
        raw_list = [p.strip() for p in raw.replace("\n", ",").split(",") if p.strip()]
    elif isinstance(raw, list):
        raw_list = [str(p).strip() for p in raw if str(p).strip()]
    else:
        raise InputError("`cve_ids` must be a list of CVE IDs (or a comma-separated string).")
    if not raw_list:
        raise InputError("`cve_ids` must contain at least one CVE ID.")
    invalid = [c for c in raw_list if not _CVE_RE.match(c.upper())]
    if invalid:
        raise InputError(
            "Invalid CVE ID(s): " + ", ".join(invalid[:5]) + ". Expected format CVE-YYYY-NNNN (e.g. CVE-2021-44228)."
        )
    return list(dict.fromkeys(c.upper() for c in raw_list))


def kev_check_core(sc: SourceClient, *, cve_ids: Any, include_epss: bool = True) -> dict[str, Any]:
    cves = _normalize_cve_list(cve_ids)

    sources_failed: list[str] = []
    source_errors: dict[str, str] = {}
    kev_catalog: dict[str, Any] | None = None
    try:
        kev_catalog = sc.kev_catalog()
    except SourceError as exc:
        sources_failed.append("cisa_kev")
        source_errors["cisa_kev"] = str(exc)

    epss_map: dict[str, dict[str, Any]] = {}
    if include_epss:
        try:
            epss_map = sc.epss_lookup(cves)
        except SourceError as exc:
            sources_failed.append("first_epss")
            source_errors["first_epss"] = str(exc)

    if kev_catalog is None and (not include_epss or "first_epss" in sources_failed):
        raise SourceError("All requested upstream sources (CISA KEV, FIRST EPSS) are unavailable.")

    kev_index = kev_catalog["by_cve"] if kev_catalog else None

    rows: list[tuple[int, dict[str, Any]]] = []
    for idx, cve in enumerate(cves):
        entry = kev_index.get(cve) if kev_index is not None else None
        in_kev = None if kev_index is None else bool(entry)
        ransomware = None if kev_index is None else bool(entry and str(entry.get("knownRansomwareCampaignUse") or "").strip().lower() == "known")
        epss_row = epss_map.get(cve)
        kev_payload = None
        if entry:
            kev_payload = {
                "cve_id": cve,
                "vendor_project": entry.get("vendorProject"),
                "product": entry.get("product"),
                "vulnerability_name": entry.get("vulnerabilityName"),
                "date_added": entry.get("dateAdded"),
                "due_date": entry.get("dueDate"),
                "required_action": truncate_text(entry.get("requiredAction"), 300),
                "short_description": truncate_text(entry.get("shortDescription"), 400),
                "ransomware_use": entry.get("knownRansomwareCampaignUse"),
                "cwes": entry.get("cwes") or [],
            }
        rows.append(
            (
                idx,
                {
                    "cve_id": cve,
                    "in_cisa_kev": in_kev,
                    "known_ransomware_use": ransomware,
                    "kev": kev_payload,
                    "epss": epss_row["epss"] if epss_row else None,
                    "epss_percentile": epss_row["percentile"] if epss_row else None,
                    "epss_date": epss_row.get("date") if epss_row else None,
                    "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                },
            )
        )

    rows.sort(
        key=lambda pair: (
            0 if pair[1]["in_cisa_kev"] else 1,
            -(pair[1]["epss"] if pair[1]["epss"] is not None else -1.0),
            pair[0],
        )
    )
    results = [row for _, row in rows]

    with_epss = [r for r in results if r["epss"] is not None]
    top_epss_row = max(with_epss, key=lambda r: r["epss"]) if with_epss else None
    epss_dates = [str(v.get("date")) for v in epss_map.values() if v.get("date")]
    kev_hits = sum(1 for r in results if r["in_cisa_kev"])
    ransomware_hits = sum(1 for r in results if r["known_ransomware_use"])

    return {
        "query": {"cve_ids": cves, "count": len(cves), "include_epss": include_epss},
        "summary": {
            "total": len(results),
            "in_cisa_kev": kev_hits,
            "known_ransomware_use": ransomware_hits,
            "not_in_cisa_kev": (len(results) - kev_hits) if kev_index is not None else None,
            "with_epss": len(with_epss),
            "highest_epss": top_epss_row["epss"] if top_epss_row else None,
            "highest_epss_cve": top_epss_row["cve_id"] if top_epss_row else None,
            "kev_share": round(kev_hits / len(results), 3) if kev_index is not None else None,
            "sort_order": "kev_first_then_epss_desc",
        },
        "results": results,
        "evidence": {
            "sources_checked": ["cisa_kev", "first_epss"] if include_epss else ["cisa_kev"],
            "sources_failed": sources_failed,
            "source_errors": source_errors,
            "partial": bool(sources_failed),
            "kev_requests": sc.kev_requests,
            "epss_requests": sc.epss_requests,
            "kev_catalog": (
                {
                    "version": kev_catalog.get("catalog_version"),
                    "released": kev_catalog.get("date_released"),
                    "count": kev_catalog.get("count"),
                }
                if kev_catalog
                else None
            ),
            "epss_date": max(epss_dates) if epss_dates else None,
            "epss_requested": len(cves) if include_epss and "first_epss" not in sources_failed else 0,
            "epss_returned": len(epss_map),
        },
        "disclaimer": DISCLAIMER,
    }
