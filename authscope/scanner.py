"""Async scan engine. Replaces the original's sequential requests.Session loop
with bounded-concurrency asyncio + aiohttp, adds retry/backoff, a negative
control probe per object, and curl repro strings on every finding.
"""

from __future__ import annotations

import asyncio
import copy
import json as _json
import logging
import shlex
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import aiohttp

from .detectors import build_finding, evaluate
from .id_mutator import generate_candidate_ids
from .models import Endpoint, Finding, ProbeResult, Profile
from .ratelimit import RateLimiter

log = logging.getLogger("authscope")


def validate_allowlist(url: str, allow_hosts: set[str]) -> None:
    if not allow_hosts:
        return
    host = (urlparse(url).hostname or "").lower()
    if host not in allow_hosts:
        raise ValueError(f"Blocked target outside --allow-host list: {url}")


def _inject_query_ids(url: str, query_id_params: list[str], obj_id: str) -> str:
    if not query_id_params:
        return url
    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query))
    for p in query_id_params:
        params[p] = obj_id
    new_query = urlencode(params)
    return urlunparse(parsed._replace(query=new_query))


def _inject_body_ids(
    body: dict | None, body_id_fields: list[str], obj_id: str
) -> dict | None:
    if body is None or not body_id_fields:
        return body
    out = copy.deepcopy(body)
    for field in body_id_fields:
        parts = field.split(".")
        cursor = out
        for key in parts[:-1]:
            if isinstance(cursor, dict) and isinstance(cursor.get(key), dict):
                cursor = cursor[key]
            else:
                cursor = None
                break
        if isinstance(cursor, dict) and parts[-1] in cursor:
            cursor[parts[-1]] = obj_id
    return out


def _curl_repro(
    method: str, url: str, headers: dict, cookies: dict, body: dict | None
) -> str:
    parts = ["curl", "-s", "-X", shlex.quote(method)]
    for k, v in headers.items():
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    for k, v in cookies.items():
        parts += ["-b", shlex.quote(f"{k}={v}")]
    if body is not None:
        parts += ["-H", shlex.quote("Content-Type: application/json")]
        parts += ["-d", shlex.quote(_json.dumps(body))]
    parts.append(shlex.quote(url))
    return " ".join(parts)


class Scanner:
    def __init__(
        self,
        profiles: dict[str, Profile],
        allow_hosts: set[str],
        timeout: float = 10.0,
        concurrency: int = 8,
        requests_per_second: float = 20.0,
        max_retries: int = 2,
        safe_methods_only: bool = False,
        id_spread: int = 0,
        anonymous_profile_name: str | None = None,
    ) -> None:
        self.profiles = profiles
        self.allow_hosts = allow_hosts
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.semaphore = asyncio.Semaphore(concurrency)
        self.rate_limiter = RateLimiter(requests_per_second)
        self.max_retries = max_retries
        self.safe_methods_only = safe_methods_only
        self.id_spread = max(0, id_spread)
        self.anonymous_profile_name = anonymous_profile_name or next(
            (n for n, p in profiles.items() if p.role in {"anonymous", "unauth", "guest"}),
            None,
        )

    async def _request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str,
        profile: Profile,
        json_body: dict | None,
    ) -> ProbeResult:
        last_error: str | None = None
        for attempt in range(self.max_retries + 1):
            await self.rate_limiter.acquire()
            try:
                async with self.semaphore:
                    start = time.monotonic()
                    async with session.request(
                        method,
                        url,
                        headers=profile.headers,
                        cookies=profile.cookies,
                        json=json_body,
                        timeout=self.timeout,
                        ssl=False,
                        allow_redirects=False,
                    ) as resp:
                        text = await resp.text()
                        elapsed = (time.monotonic() - start) * 1000
                        return ProbeResult(
                            profile_name=profile.name,
                            status=resp.status,
                            elapsed_ms=round(elapsed, 1),
                            body_text=text,
                            content_length=len(text.encode("utf-8", errors="ignore")),
                            headers=dict(resp.headers),
                        )
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = str(exc)
                log.debug(
                    "Request error (attempt %d) for %s %s: %s", attempt, method, url, exc
                )
                await asyncio.sleep(0.25 * (attempt + 1))

        return ProbeResult(
            profile_name=profile.name,
            status=0,
            elapsed_ms=0.0,
            body_text="",
            content_length=0,
            headers={},
            error=last_error or "unknown error",
        )

    async def _scan_one_object(
        self,
        session: aiohttp.ClientSession,
        endpoint: Endpoint,
        target_url: str,
        obj_id: str,
    ) -> list[Finding]:
        owner = self.profiles[endpoint.owner_profile]
        owner_body = _inject_body_ids(endpoint.json_body, endpoint.body_id_fields, obj_id)

        owner_result = await self._request(
            session, endpoint.method, target_url, owner, owner_body
        )

        findings: list[Finding] = []
        if owner_result.status != endpoint.expected_owner_status or owner_result.error:
            return findings

        negative_control: ProbeResult | None = None
        if self.anonymous_profile_name and self.anonymous_profile_name in self.profiles:
            anon = self.profiles[self.anonymous_profile_name]
            negative_control = await self._request(
                session,
                endpoint.method,
                target_url,
                anon,
                _inject_body_ids(endpoint.json_body, endpoint.body_id_fields, obj_id),
            )

        for prof_name, profile in self.profiles.items():
            if prof_name == endpoint.owner_profile:
                continue
            if self.anonymous_profile_name == prof_name and negative_control is not None:
                tested_result = negative_control
            else:
                tested_body = _inject_body_ids(
                    endpoint.json_body, endpoint.body_id_fields, obj_id
                )
                tested_result = await self._request(
                    session, endpoint.method, target_url, profile, tested_body
                )

            verdict = evaluate(
                endpoint.method,
                owner_result,
                tested_result,
                negative_control,
                endpoint.expected_owner_status,
            )
            if verdict is None:
                continue
            severity, confidence, reason = verdict
            curl = _curl_repro(
                endpoint.method,
                target_url,
                profile.headers,
                profile.cookies,
                _inject_body_ids(endpoint.json_body, endpoint.body_id_fields, obj_id),
            )
            findings.append(
                build_finding(
                    endpoint_name=endpoint.name,
                    method=endpoint.method,
                    target_url=target_url,
                    owner_name=endpoint.owner_profile,
                    tested_name=prof_name,
                    owner=owner_result,
                    tested=tested_result,
                    severity=severity,
                    confidence=confidence,
                    reason=reason,
                    curl_repro=curl,
                    tags=endpoint.tags,
                )
            )
        return findings

    async def scan_endpoint(
        self,
        session: aiohttp.ClientSession,
        endpoint: Endpoint,
        global_id_pool: list[str],
    ) -> list[Finding]:
        if self.safe_methods_only and endpoint.method not in {"GET", "HEAD", "OPTIONS"}:
            return []
        if endpoint.owner_profile not in self.profiles:
            log.warning(
                "Endpoint %r references unknown profile %r — skipping",
                endpoint.name,
                endpoint.owner_profile,
            )
            return []

        validate_allowlist(endpoint.url, self.allow_hosts)

        ids = (
            generate_candidate_ids(endpoint.ids, global_id_pool, spread=self.id_spread)
            if endpoint.mutate_ids and self.id_spread > 0
            else endpoint.ids
        )

        tasks = []
        for obj_id in ids:
            target_url = (
                endpoint.url.replace("{id}", str(obj_id))
                if "{id}" in endpoint.url
                else endpoint.url
            )
            target_url = _inject_query_ids(target_url, endpoint.query_id_params, obj_id)
            validate_allowlist(target_url, self.allow_hosts)
            tasks.append(self._scan_one_object(session, endpoint, target_url, obj_id))

        results = await asyncio.gather(*tasks)
        return [f for batch in results for f in batch]

    async def run(self, endpoints: list[Endpoint]) -> list[Finding]:
        global_id_pool = sorted({i for ep in endpoints for i in ep.ids if i})
        connector = aiohttp.TCPConnector(limit=0)
        async with aiohttp.ClientSession(connector=connector) as session:
            all_findings: list[Finding] = []
            for endpoint in endpoints:
                findings = await self.scan_endpoint(session, endpoint, global_id_pool)
                all_findings.extend(findings)
            return all_findings