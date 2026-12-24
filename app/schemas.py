"""Request models (Pydantic v2) for the Dependency Patch Priority & Exploit Risk API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

_ECOSYSTEM_HELP = (
    "Package ecosystem (case-insensitive): npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, "
    "Packagist, Pub, Hex, SwiftURL, ConanCenter, GitHub Actions, Debian, Alpine, Ubuntu. "
    "Distro releases can be given in the ecosystem (`Debian:12`, `Ubuntu:22.04`, `Alpine:v3.19`) or in `release`."
)


def _strip_required(value: Any, field: str) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"`{field}` must not be blank.")
        return text
    return value


def _to_cve_list(value: Any) -> Any:
    if isinstance(value, str):
        parts = [p.strip() for p in value.replace("\n", ",").split(",") if p.strip()]
        return parts
    return value


class PackageRiskRequest(BaseModel):
    model_config = ConfigDict(
        extra="ignore",
        json_schema_extra={
            "examples": [
                {
                    "summary": "npm package with known CVEs (lodash 4.17.15)",
                    "value": {
                        "ecosystem": "npm",
                        "package": "lodash",
                        "version": "4.17.15",
                    },
                },
                {
                    "summary": "Known-exploited CVE + ransomware flag (Log4Shell, Maven log4j-core 2.14.1)",
                    "value": {
                        "ecosystem": "Maven",
                        "package": "org.apache.logging.log4j:log4j-core",
                        "version": "2.14.1",
                        "ci_threshold": 75,
                    },
                },
                {
                    "summary": "PyPI package, compact response without the vulnerability list",
                    "value": {
                        "ecosystem": "PyPI",
                        "package": "requests",
                        "version": "2.19.0",
                        "include_vulnerabilities": False,
                    },
                },
            ]
        },
    )

    ecosystem: str = Field(..., min_length=1, max_length=60, description=_ECOSYSTEM_HELP)
    package: str = Field(
        ...,
        min_length=1,
        max_length=200,
        description="Package name exactly as the ecosystem expects (e.g. `lodash`, `flask`, `org.apache.logging.log4j:log4j-core`).",
    )
    version: str = Field(..., min_length=1, max_length=80, description="Exact installed version to audit (e.g. `4.17.15`, `2.14.1`). Invalid version strings are rejected with HTTP 422.")
    release: str | None = Field(
        None,
        max_length=40,
        description="Distro release for Debian / Ubuntu / Alpine packages (e.g. `12`, `22.04`, `v3.19`), or pass a qualified ecosystem such as `Debian:12`. Required for distro packages when it cannot be inferred from the version.",
    )
    ci_threshold: int = Field(
        75,
        ge=1,
        le=100,
        description="`patch_priority_score` at or above which `ci_should_fail` is `true`. Default 75 (= critical_patch_now).",
    )
    include_vulnerabilities: bool = Field(True, description="Include the compact per-vulnerability list (sorted by priority_score).")
    max_vulnerabilities: int = Field(20, ge=0, le=100, description="Maximum vulnerabilities to return (default 20). Scoring always uses all of them.")

    @field_validator("ecosystem", "package", "version", mode="before")
    @classmethod
    def _strip_fields(cls, v: Any, info) -> Any:
        return _strip_required(v, info.field_name)


class BatchItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    label: str | None = Field(None, max_length=80, description="Your own identifier for this dependency (e.g. `frontend/package.json`), echoed back.")
    ecosystem: str = Field(..., min_length=1, max_length=60, description=_ECOSYSTEM_HELP)
    package: str = Field(..., min_length=1, max_length=200, description="Package name.")
    version: str = Field(..., min_length=1, max_length=80, description="Installed version.")
    release: str | None = Field(None, max_length=40, description="Distro release for Debian / Ubuntu / Alpine packages (e.g. `12`, `22.04`, `v3.19`).")

    @field_validator("ecosystem", "package", "version", mode="before")
    @classmethod
    def _strip_fields(cls, v: Any, info) -> Any:
        return _strip_required(v, info.field_name)


class BatchAuditRequest(BaseModel):
    model_config = ConfigDict(
        extra="ignore",
        json_schema_extra={
            "examples": [
                {
                    "summary": "Audit 4 dependencies and fail CI when any package scores 75+",
                    "value": {
                        "items": [
                            {"label": "frontend", "ecosystem": "npm", "package": "lodash", "version": "4.17.15"},
                            {"label": "api", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"},
                            {"label": "legacy-bot", "ecosystem": "PyPI", "package": "requests", "version": "2.19.0"},
                            {"label": "ui-utils", "ecosystem": "npm", "package": "left-pad", "version": "1.3.0"},
                        ],
                        "ci_threshold": 75,
                    },
                }
            ]
        },
    )

    items: list[BatchItem] = Field(..., min_length=1, max_length=50, description="1–50 dependencies (`ecosystem`, `package`, `version`, optional `label`).")
    ci_threshold: int = Field(75, ge=1, le=100, description="Score at or above which a package (and the batch) reports `ci_should_fail: true`. Default 75.")
    include_vulnerabilities: bool = Field(False, description="Include compact per-vulnerability lists in each result.")
    max_vulnerabilities: int = Field(3, ge=0, le=20, description="Vulnerabilities returned per item when `include_vulnerabilities` is true.")


class KevCheckRequest(BaseModel):
    model_config = ConfigDict(
        extra="ignore",
        json_schema_extra={
            "examples": [
                {
                    "summary": "Check 4 CVEs against CISA KEV + EPSS",
                    "value": {
                        "cve_ids": ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-23897", "CVE-2020-28500"],
                    },
                },
                {
                    "summary": "Comma-separated string is accepted too",
                    "value": {"cve_ids": "CVE-2021-44228, CVE-2023-44487", "include_epss": True},
                },
            ]
        },
    )

    cve_ids: list[str] = Field(
        ...,
        min_length=1,
        max_length=100,
        description="1–100 CVE IDs (`CVE-YYYY-NNNN`). A comma-separated string is also accepted.",
    )
    include_epss: bool = Field(True, description="Also attach the FIRST EPSS 30-day exploit probability and percentile.")

    @field_validator("cve_ids", mode="before")
    @classmethod
    def _cve_ids(cls, v: Any) -> Any:
        return _to_cve_list(v)

    @field_validator("cve_ids")
    @classmethod
    def _clean_cve_ids(cls, v: list[str]) -> list[str]:
        cleaned = [str(item).strip().upper() for item in v if str(item).strip()]
        if not cleaned:
            raise ValueError("`cve_ids` must contain at least one CVE ID.")
        return cleaned
