#!/usr/bin/env python3
"""AuthScope: async multi-role IDOR/BOLA & access control differential tester.

Usage:
    authscope --profiles profiles.json --endpoints endpoints.json \\
              --allow-host 127.0.0.1 --out-md report.md --out-html report.html
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any

from .models import Endpoint, Profile
from .report import render_html, render_json, render_markdown, summarize
from .scanner import Scanner

log = logging.getLogger("authscope")


def _load_structured(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError:
            print(
                "YAML config given but PyYAML isn't installed. "
                "Run: pip install pyyaml  (or use a .json file instead)",
                file=sys.stderr,
            )
            sys.exit(2)
        return yaml.safe_load(text)
    return json.loads(text)


def load_profiles(path: Path) -> dict[str, Profile]:
    raw = _load_structured(path)
    return {name: Profile.from_dict(name, data) for name, data in raw.items()}


def load_endpoints(path: Path) -> list[Endpoint]:
    raw = _load_structured(path)
    return [Endpoint.from_dict(item) for item in raw]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="authscope",
        description="Async multi-role IDOR/BOLA & access control differential tester "
        "(OWASP API1:2023 Broken Object Level Authorization).",
    )
    parser.add_argument("--profiles", required=True, type=Path, help="Path to profiles JSON/YAML")
    parser.add_argument("--endpoints", required=True, type=Path, help="Path to endpoints JSON/YAML")
    parser.add_argument(
        "--allow-host", action="append", default=[],
        help="Allowed target hostname (repeatable). Strongly recommended: scoping to "
        "hosts you're authorized to test is what keeps this a safe tool.",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout (seconds)")
    parser.add_argument("--concurrency", type=int, default=8, help="Max in-flight requests")
    parser.add_argument("--rps", type=float, default=20.0, help="Max requests per second (0 = unlimited)")
    parser.add_argument("--retries", type=int, default=2, help="Retries on network error")
    parser.add_argument(
        "--id-spread", type=int, default=0,
        help="If >0 and an endpoint sets mutate_ids=true, also probe +/- N neighbouring "
        "numeric IDs and swap in IDs seen elsewhere in the file",
    )
    parser.add_argument("--safe-only", action="store_true", help="Skip state-changing HTTP methods")
    parser.add_argument("--out-json", type=Path, help="Write JSON findings report")
    parser.add_argument("--out-md", type=Path, help="Write Markdown findings report")
    parser.add_argument("--out-html", type=Path, help="Write a styled standalone HTML report")
    parser.add_argument("--quiet", action="store_true", help="Suppress the printed Markdown summary")
    parser.add_argument("--verbose", action="store_true", help="Debug logging")
    parser.add_argument(
        "--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None,
        help="Exit non-zero if a finding at or above this severity is found (for CI gating)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if not args.allow_host:
        log.warning(
            "No --allow-host given — AuthScope will probe whatever hosts appear in your "
            "endpoints file. Only ever point this at systems you're authorized to test."
        )

    profiles = load_profiles(args.profiles)
    endpoints = load_endpoints(args.endpoints)
    allow_hosts = {h.strip().lower() for h in args.allow_host if h.strip()}

    scanner = Scanner(
        profiles=profiles,
        allow_hosts=allow_hosts,
        timeout=args.timeout,
        concurrency=args.concurrency,
        requests_per_second=args.rps,
        max_retries=args.retries,
        safe_methods_only=args.safe_only,
        id_spread=args.id_spread,
    )

    try:
        findings = asyncio.run(scanner.run(endpoints))
    except ValueError as exc:
        print(f"authscope: {exc}", file=sys.stderr)
        return 2

    md = render_markdown(findings)
    if not args.quiet:
        print(md)

    if args.out_md:
        args.out_md.write_text(md, encoding="utf-8")
    if args.out_json:
        args.out_json.write_text(render_json(findings), encoding="utf-8")
    if args.out_html:
        args.out_html.write_text(render_html(findings), encoding="utf-8")

    if args.fail_on:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        threshold = order[args.fail_on]
        counts = summarize(findings)
        if any(order[sev] <= threshold and n > 0 for sev, n in counts.items() if sev in order):
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
