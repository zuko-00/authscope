# AuthScope

**Async multi-role IDOR/BOLA & access-control differential tester** — built to find
[OWASP API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
issues: the class of bug where an API returns another user's data (or lets another
user mutate it) because object ownership is never checked server-side.

AuthScope sends the *same* request as several different identities (owner,
other user, admin, anonymous) and flags cases where a non-owner gets back data
that looks like the owner's. It's built for use against systems you're
authorized to test — a `--allow-host` allowlist is there to keep it scoped.

## What's new in this version

The first draft proved the concept with a synchronous `requests.Session` loop
and a single "is key overlap high" heuristic. This version is built to survive
contact with real, messier APIs and to produce output someone would actually
read in a pentest report:

- **Async + concurrent** (`aiohttp` + bounded semaphore) instead of one request
  at a time — scans in seconds instead of minutes, with a token-bucket rate
  limiter (`--rps`) so it doesn't trip a WAF or hammer a fragile staging box.
- **Negative control per object.** Before calling something an IDOR, AuthScope
  also probes anonymously. If *that* succeeds too, the endpoint probably has no
  auth at all rather than a per-object ownership bug — still worth flagging,
  but reported as `needs_review` instead of `confirmed`, so you don't waste
  review time on duplicate noise.
- **ID injection beyond the URL path**: `{id}` in the path still works, but IDs
  can now also be swapped into query params (`query_id_params`) or JSON body
  fields (`body_id_fields`), which is where a lot of real-world BOLA bugs
  actually live.
- **ID mutation** (`--id-spread N`, per-endpoint `mutate_ids: true`): widens
  coverage by probing numeric neighbours (`101` → `99,100,102,103`) and
  swapping in IDs seen elsewhere in the endpoint file — catches IDOR on IDs you
  didn't think to list by hand.
- **Sensitive-field detection**: flags exposed emails, tokens, SSNs, etc. by
  field name and bumps severity when a finding actually leaks something, not
  just structurally similar JSON.
- **Confidence + severity, not just severity**: `confirmed` / `likely` /
  `needs_review`, so findings are triageable instead of all-or-nothing.
- **Curl repro line on every finding** — paste it straight into a report or a
  terminal to reproduce the issue, no reconstruction needed.
- **Three report formats**: Markdown (for a writeup), JSON (for CI or further
  tooling), and a self-contained styled HTML report (dark/light aware) you can
  open in a browser or attach to a deliverable.
- **CI gating**: `--fail-on HIGH` exits non-zero if anything at or above that
  severity is found — wire it into a pipeline as a regression check.
- **YAML or JSON** config, your choice.
- **Retries with backoff** on transient network errors, so one dropped
  connection doesn't cost you a whole endpoint's results.
- **Restructured as a small package** (`authscope/`) with unit tests for the
  detection and ID-mutation logic, instead of one script — the kind of
  structure that's easy to extend with a new detector later.

## Install

```bash
pip install -r requirements.txt
# optional, only if you use .yaml config files:
pip install pyyaml
```

## Usage

```bash
python authscope.py \
  --profiles examples/profiles.json \
  --endpoints examples/endpoints.json \
  --allow-host 127.0.0.1 \
  --concurrency 10 --rps 15 \
  --out-md report.md --out-json report.json --out-html report.html
```

Key flags:

| Flag | Purpose |
|---|---|
| `--allow-host HOST` | Restrict targets to these hostnames (repeatable). Omitting it scans whatever's in the endpoints file — not recommended. |
| `--safe-only` | Only probe GET/HEAD/OPTIONS — skip state-changing requests. |
| `--id-spread N` | Enable neighbour/swap ID mutation for endpoints marked `mutate_ids: true`. |
| `--rps` / `--concurrency` | Throttle to be a good citizen on the target. |
| `--fail-on SEVERITY` | Exit code 1 if a finding at/above this severity exists — for CI. |

## Config format

`profiles.json` — one entry per identity to test as:

```json
{
  "user_a": { "role": "user", "headers": { "Authorization": "Bearer ..." } },
  "unauth": { "role": "anonymous", "headers": {} }
}
```

`role: "anonymous"` (or `unauth`/`guest`) marks the negative-control profile.

`endpoints.json` — one entry per endpoint to test, each probed with every
profile and diffed against the `owner_profile`'s response:

```json
{
  "name": "Get order by ID",
  "method": "GET",
  "url": "http://host/api/orders/{id}",
  "owner_profile": "user_a",
  "ids": ["101", "102"],
  "mutate_ids": true,
  "query_id_params": [],
  "body_id_fields": [],
  "expected_owner_status": 200,
  "tags": ["orders"]
}
```

## Project layout

```
authscope/
├── authscope.py              # thin CLI entry point
├── authscope/
│   ├── cli.py                # arg parsing, orchestration
│   ├── scanner.py            # async engine, concurrency, retries, ID injection
│   ├── detectors.py          # diffing + negative-control + sensitive-field logic
│   ├── id_mutator.py         # numeric neighbour / UUID-swap ID generation
│   ├── models.py             # Profile / Endpoint / ProbeResult / Finding
│   ├── report.py             # Markdown / JSON / HTML rendering
│   └── ratelimit.py          # token-bucket limiter
├── examples/
│   ├── profiles.json
│   └── endpoints.json
├── tests/
│   ├── test_detectors.py
│   └── test_id_mutator.py
└── requirements.txt
```

## Testing it against a known-vulnerable target

Point it at any app with an IDOR (e.g. a deliberately vulnerable Flask app
that returns another user's order by ID with no ownership check) and it will
flag it with `confidence: confirmed`, the overlapping JSON keys, the exposed
field names, and a ready-to-paste curl repro. Run `pytest tests/` to exercise
the detection and mutation logic directly without needing a live target.

## Responsible use

Redirects are disabled (allow_redirects=False) so you see raw auth/routing responses instead of silently following redirects.

TLS verification is currently disabled (ssl=False) for local lab targets—keep it away from untrusted external networks.

This tool makes real HTTP requests with credentials you supply, including
state-changing ones (PUT/PATCH/DELETE/POST) unless you pass `--safe-only`.
Only point it at systems you own or are explicitly authorized to test, and use
`--allow-host` to enforce that scope.
