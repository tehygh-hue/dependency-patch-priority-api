"""CVSS v3.x base-score calculator and severity label helpers.

OSV advisories ship CVSS vectors as strings (``CVSS:3.1/AV:N/AC:L/...``) instead
of a numeric score, so we compute the official FIRST CVSS v3.0 / v3.1 base score
from the vector. CVSS v4.0 vectors are not scored here (the v4 macro-vector
formula is materially more complex); when only a v4 vector exists the advisory's
``database_specific.severity`` label is mapped to a conservative CVSS-equivalent
and the basis is reported in ``cvss_source``.
"""

from __future__ import annotations

import math

# CVSS v3.x metric weights (FIRST specification)
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

# Severity label -> conservative CVSS-equivalent (used only when no v3 vector exists)
SEVERITY_CVSS_FALLBACK = {
    "CRITICAL": 9.5,
    "HIGH": 8.0,
    "MODERATE": 5.5,
    "MEDIUM": 5.5,
    "LOW": 3.0,
}

SEVERITY_LABEL = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}


def normalize_severity_label(value: object) -> str | None:
    """Map an OSV/GHSA severity label to critical / high / medium / low."""
    if value is None:
        return None
    return SEVERITY_LABEL.get(str(value).strip().upper())


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest number, to one decimal, >= value."""
    return math.ceil(value * 10 - 1e-9) / 10.0


def cvss_v3_base_score(vector: str | None) -> float | None:
    """Compute the CVSS v3.0 / v3.1 base score from a vector string.

    Returns ``None`` when the vector is not a valid v3 base vector.
    """
    if not vector or not isinstance(vector, str):
        return None
    text = vector.strip()
    if text.upper().startswith("CVSS:4"):
        return None
    metrics: dict[str, str] = {}
    for part in text.split("/"):
        if ":" not in part:
            continue
        key, _, value = part.partition(":")
        key = key.strip().upper()
        if key == "CVSS":  # the "CVSS:3.1" prefix
            continue
        metrics[key] = value.strip().upper()
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED)[metrics["PR"]]
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope == "C":
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))
