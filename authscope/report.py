"""Renders scan findings as Markdown, JSON, or a self-contained HTML report."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape

from .models import Finding

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity.value, 9), f.endpoint_name))


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


def render_markdown(findings: list[Finding]) -> str:
    findings = sort_findings(findings)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = summarize(findings)
    lines = [
        "# AuthScope Access Control Report",
        f"- Generated: {ts}",
        f"- Total findings: {len(findings)}",
        f"- By severity: " + ", ".join(f"{k}={v}" for k, v in counts.items() if v),
        "",
    ]
    if not findings:
        lines.append("No differential IDOR/BOLA anomalies flagged.")
        return "\n".join(lines) + "\n"

    for idx, f in enumerate(findings, 1):
        lines.extend(
            [
                f"## {idx}. [{f.severity.value}] {f.endpoint_name} ({f.method}) — confidence: {f.confidence}",
                f"- URL: `{f.target_url}`",
                f"- Owner (`{f.owner_profile}`): HTTP {f.owner_status} ({f.owner_len}B)",
                f"- Tested (`{f.tested_profile}`): HTTP {f.tested_status} ({f.tested_len}B)",
                f"- JSON key overlap: `{f.json_key_overlap}`",
                f"- Sensitive fields exposed: {', '.join(f.sensitive_fields_exposed) or 'none detected'}",
                f"- Evidence: {f.reason}",
                f"- Repro: `{f.curl_repro}`",
                "- Remediation: Enforce object-level ownership checks server-side on every request "
                "and return 403/404 for unauthorized subjects; do not rely on client-side role checks.",
                "",
            ]
        )
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    findings = sort_findings(findings)
    payload = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AuthScope Report</title>
<style>
  :root {{
    --bg: #0b0f14; --panel: #121821; --text: #e6edf3; --muted: #8b98a5;
    --crit: #ff4d5e; --high: #ff9d42; --med: #ffd166; --low: #4db5ff; --info: #6b7785;
    --border: #22303c;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{ --bg: #f5f7fa; --panel: #ffffff; --text: #1b2430; --muted: #5a6572; --border: #e0e5ea; }}
  }}
  body {{ background: var(--bg); color: var(--text); font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 2rem; }}
  h1 {{ font-size: 1.5rem; }}
  .meta {{ color: var(--muted); margin-bottom: 1.5rem; }}
  .summary {{ display: flex; gap: 0.75rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .pill {{ padding: 0.3rem 0.8rem; border-radius: 999px; font-weight: 600; font-size: 0.85rem; }}
  .pill.CRITICAL {{ background: var(--crit); color: #1a0000; }}
  .pill.HIGH {{ background: var(--high); color: #1a0f00; }}
  .pill.MEDIUM {{ background: var(--med); color: #1a1500; }}
  .pill.LOW {{ background: var(--low); color: #001a2a; }}
  .pill.INFO {{ background: var(--info); color: #fff; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1rem; }}
  .card h2 {{ margin-top: 0; font-size: 1.05rem; }}
  .row {{ display: flex; gap: 0.5rem; flex-wrap: wrap; margin: 0.25rem 0; font-size: 0.92rem; }}
  .label {{ color: var(--muted); min-width: 140px; }}
  code, pre {{ background: rgba(127,127,127,0.12); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.85rem; overflow-x: auto; }}
  pre {{ padding: 0.75rem; white-space: pre-wrap; word-break: break-all; }}
  .empty {{ color: var(--muted); font-style: italic; }}
</style>
</head>
<body>
  <h1>AuthScope Access Control Report</h1>
  <div class="meta">Generated {ts} &middot; {total} findings</div>
  <div class="summary">{pills}</div>
  {body}
</body>
</html>
"""

_CARD_TEMPLATE = """
  <div class="card">
    <h2><span class="pill {sev}">{sev}</span> {name} &mdash; {method} <span style="color:var(--muted); font-weight:400;">({confidence})</span></h2>
    <div class="row"><span class="label">URL</span><code>{url}</code></div>
    <div class="row"><span class="label">Owner ({owner})</span>HTTP {owner_status} ({owner_len}B)</div>
    <div class="row"><span class="label">Tested ({tested})</span>HTTP {tested_status} ({tested_len}B)</div>
    <div class="row"><span class="label">Key overlap</span>{overlap}</div>
    <div class="row"><span class="label">Sensitive fields</span>{sensitive}</div>
    <div class="row"><span class="label">Evidence</span>{reason}</div>
    <pre>{curl}</pre>
  </div>
"""


def render_html(findings: list[Finding]) -> str:
    findings = sort_findings(findings)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = summarize(findings)
    pills = "".join(f'<span class="pill {k}">{k}: {v}</span>' for k, v in counts.items() if v)

    if not findings:
        body = '<p class="empty">No differential IDOR/BOLA anomalies flagged.</p>'
    else:
        body = "".join(
            _CARD_TEMPLATE.format(
                sev=f.severity.value,
                name=escape(f.endpoint_name),
                method=f.method,
                confidence=f.confidence,
                url=escape(f.target_url),
                owner=escape(f.owner_profile),
                owner_status=f.owner_status,
                owner_len=f.owner_len,
                tested=escape(f.tested_profile),
                tested_status=f.tested_status,
                tested_len=f.tested_len,
                overlap=f.json_key_overlap,
                sensitive=escape(", ".join(f.sensitive_fields_exposed) or "none detected"),
                reason=escape(f.reason),
                curl=escape(f.curl_repro),
            )
            for f in findings
        )

    return _HTML_TEMPLATE.format(ts=ts, total=len(findings), pills=pills, body=body)
