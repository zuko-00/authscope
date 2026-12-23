"""Generates additional candidate object IDs beyond the ones explicitly listed.

This widens IDOR coverage without the user having to enumerate every ID by hand:
sequential neighbours of numeric IDs, and swaps across the pool of IDs already
seen elsewhere in the endpoint file (useful for UUIDs, which can't be guessed
by incrementing).
"""

from __future__ import annotations

import re

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def is_numeric(value: str) -> bool:
    return bool(re.fullmatch(r"-?\d+", value))


def is_uuid(value: str) -> bool:
    return bool(_UUID_RE.match(value))


def mutate_numeric(value: str, spread: int = 2) -> list[str]:
    n = int(value)
    candidates = set()
    for delta in range(-spread, spread + 1):
        if delta == 0:
            continue
        candidate = n + delta
        if candidate >= 0:
            candidates.add(str(candidate))
    return sorted(candidates, key=int)


def generate_candidate_ids(
    base_ids: list[str],
    global_id_pool: list[str] | None = None,
    spread: int = 2,
) -> list[str]:
    """Return base_ids plus plausible neighbours/swaps, de-duplicated, order preserved."""
    seen = list(dict.fromkeys(base_ids))
    extra: list[str] = []

    for value in base_ids:
        if is_numeric(value):
            extra.extend(mutate_numeric(value, spread=spread))

    if global_id_pool:
        for candidate in global_id_pool:
            if candidate not in seen and candidate not in extra:
                extra.append(candidate)

    combined = seen + [e for e in extra if e not in seen]
    return combined
