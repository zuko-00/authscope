"""Detection logic: turns a set of probe results into (or not into) a Finding.

Design goals, versus a naive "did I get a 200 back" check:
  1. Use a negative control (anonymous/no-auth request) so a target that simply
     doesn't enforce auth on ANY request isn't repeatedly flagged as a fresh
     "bypass" for every profile — it's one finding, not N.
  2. Weight state-changing methods and sensitive-field exposure higher.
  3. Report a confidence level, not just a severity, so the user can triage.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .models import Finding, ProbeResult, Severity

STATE_CHANGING_METHODS = {"PUT", "PATCH", "DELETE", "POST"}

# Field-name patterns that indicate PII / secrets worth calling out specifically.
SENSITIVE_FIELD_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"password", r"passwd", r"secret", r"token", r"api[_-]?key",
        r"ssn", r"social[_-]?security", r"credit[_-]?card", r"card[_-]?number",
        r"cvv", r"email", r"phone", r"address", r"dob", r"date[_-]?of[_-]?birth",
        r"salary", r"session", r"auth",
    ]
]


def extract_json_keys(text: str) -> set[str]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return set()

    keys: set[str] = set()

    def walk(obj: Any, prefix: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                keys.add(path)
                walk(v, path)
        elif isinstance(obj, list) and obj:
            walk(obj[0], f"{prefix}[]")

    walk(data)
    return keys


def key_similarity(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return round(len(a & b) / len(a | b), 3)


def sensitive_fields_in(text: str) -> list[str]:
    keys = extract_json_keys(text)
    hits = set()
    for key in keys:
        leaf = key.split(".")[-1].rstrip("[]")
        for pattern in SENSITIVE_FIELD_PATTERNS:
            if pattern.search(leaf):
                hits.add(leaf)
                break
    return sorted(hits)


def len_ratio(a_len: int, b_len: int) -> float:
    return min(a_len, b_len) / max(a_len, b_len, 1)


def evaluate(
    method: str,
    owner: ProbeResult,
    tested: ProbeResult,
    negative_control: ProbeResult | None,
    expected_owner_status: int,
) -> tuple[Severity, str, str] | None:
    """Returns (severity, confidence, reason) or None if nothing worth flagging."""

    if owner.error or owner.status != expected_owner_status:
        return None  # can't establish a trustworthy baseline for this ID
    if tested.error:
        return None

    if not (200 <= tested.status < 300):
        return None  # tested profile was correctly denied

    owner_keys = extract_json_keys(owner.body_text)
    tested_keys = extract_json_keys(tested.body_text)
    overlap = key_similarity(owner_keys, tested_keys)
    ratio = len_ratio(owner.content_length, tested.content_length)

    looks_like_owner_data = overlap >= 0.6 or ratio >= 0.5 or not owner_keys
    if not looks_like_owner_data:
        return None

    exposed = sensitive_fields_in(tested.body_text)

    # Confidence: if an unauthenticated/negative-control request to the SAME
    # object also succeeded, this endpoint may simply have no auth at all
    # rather than a per-object ownership bug. Still worth flagging, but at
    # lower confidence and we say so explicitly.
    if negative_control is not None and 200 <= negative_control.status < 300:
        confidence = "needs_review"
        reason = (
            f"HTTP {tested.status} for non-owner AND anonymous request also "
            f"succeeded (HTTP {negative_control.status}) — endpoint may lack "
            f"authentication entirely rather than having a per-object IDOR"
        )
    else:
        confidence = "confirmed" if overlap >= 0.8 else "likely"
        reason = (
            f"HTTP {tested.status} returned for non-owner "
            f"(key overlap={overlap}, size ratio={ratio:.2f})"
        )

    if exposed:
        reason += f"; sensitive fields exposed: {', '.join(exposed)}"

    base_severity = Severity.HIGH if method in STATE_CHANGING_METHODS else Severity.MEDIUM
    if exposed and base_severity == Severity.HIGH:
        base_severity = Severity.CRITICAL
    elif exposed:
        base_severity = Severity.HIGH

    if confidence == "needs_review" and base_severity == Severity.CRITICAL:
        base_severity = Severity.HIGH  # pull back one notch pending manual triage

    return base_severity, confidence, reason


def build_finding(
    endpoint_name: str,
    method: str,
    target_url: str,
    owner_name: str,
    tested_name: str,
    owner: ProbeResult,
    tested: ProbeResult,
    severity: Severity,
    confidence: str,
    reason: str,
    curl_repro: str,
    tags: list[str],
) -> Finding:
    return Finding(
        endpoint_name=endpoint_name,
        method=method,
        target_url=target_url,
        owner_profile=owner_name,
        tested_profile=tested_name,
        owner_status=owner.status,
        tested_status=tested.status,
        owner_len=owner.content_length,
        tested_len=tested.content_length,
        json_key_overlap=key_similarity(
            extract_json_keys(owner.body_text), extract_json_keys(tested.body_text)
        ),
        sensitive_fields_exposed=sensitive_fields_in(tested.body_text),
        severity=severity,
        confidence=confidence,
        reason=reason,
        curl_repro=curl_repro,
        tags=tags,
    )
