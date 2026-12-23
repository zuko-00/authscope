"""Core data models used across AuthScope."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}[self.value]


@dataclass
class Profile:
    name: str
    role: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> "Profile":
        return cls(
            name=name,
            role=data.get("role", "unknown"),
            headers=data.get("headers", {}) or {},
            cookies=data.get("cookies", {}) or {},
        )


@dataclass
class Endpoint:
    name: str
    method: str
    url: str
    owner_profile: str
    expected_owner_status: int = 200
    ids: list[str] = field(default_factory=lambda: [""])
    body_id_fields: list[str] = field(default_factory=list)
    query_id_params: list[str] = field(default_factory=list)
    json_body: dict[str, Any] | None = None
    mutate_ids: bool = False
    tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Endpoint":
        return cls(
            name=data["name"],
            method=data["method"].upper(),
            url=data["url"],
            owner_profile=data["owner_profile"],
            expected_owner_status=int(data.get("expected_owner_status", 200)),
            ids=data.get("ids") or [""],
            body_id_fields=data.get("body_id_fields", []) or [],
            query_id_params=data.get("query_id_params", []) or [],
            json_body=data.get("json"),
            mutate_ids=bool(data.get("mutate_ids", False)),
            tags=data.get("tags", []) or [],
        )


@dataclass
class ProbeResult:
    """Raw outcome of one HTTP request made during a scan."""

    profile_name: str
    status: int
    elapsed_ms: float
    body_text: str
    content_length: int
    headers: dict[str, str]
    error: str | None = None


@dataclass
class Finding:
    endpoint_name: str
    method: str
    target_url: str
    owner_profile: str
    tested_profile: str
    owner_status: int
    tested_status: int
    owner_len: int
    tested_len: int
    json_key_overlap: float
    sensitive_fields_exposed: list[str]
    severity: Severity
    confidence: str  # "confirmed" | "likely" | "needs_review"
    reason: str
    curl_repro: str
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = self.__dict__.copy()
        d["severity"] = self.severity.value
        return d
