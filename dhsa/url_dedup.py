"""Structural URL keys, exact deduplicator, and structural deduplication benchmark."""

import re
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

SPECIAL_PARA = frozenset({"action", "controller", "do", "mode", "page", "tab"})
_DYNAMIC = re.compile(
    r"(?:[+-]?\d+(?:\.\d+)?|[0-9a-f]{8,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", re.I
)


def _dynamic(value):
    return "p1" if _DYNAMIC.fullmatch(unquote(value)) else value


def normalize_url(url, special_para=SPECIAL_PARA, *, endpoint=False):
    """Replace whole variable tokens only. Preserve API versions and routing values.

    Endpoint keys omit authority and non-routing query fields. Exact URL keys
    retain repeated parameters and distinct ordinary non-numeric values.
    """
    parsed = urlsplit(url)
    route = {k.lower() for k in special_para}
    path = "/".join(_dynamic(s) for s in (parsed.path or "/").split("/"))
    query = [
        (k, v if k.lower() in route else _dynamic(v))
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if not endpoint or k.lower() in route
    ]
    # Stable sort by key so repeated values retain their relative order.
    query.sort(key=lambda item: item[0])
    return urlunsplit(
        (
            "" if endpoint else parsed.scheme,
            "" if endpoint else parsed.netloc.lower(),
            path,
            urlencode(query),
            "",
        )
    )


def normalize_path(url, special_para=SPECIAL_PARA):
    return normalize_url(url, special_para, endpoint=True)


class ExactUrlDeduplicator:
    def __init__(self, special_para=SPECIAL_PARA):
        self.special_para = tuple(special_para)
        self.keys = set()

    def __contains__(self, url):
        return normalize_url(url, self.special_para) in self.keys

    def add(self, url):
        """Return True only for a previously unseen structural key."""
        key = normalize_url(url, self.special_para)
        if key in self.keys:
            return False
        self.keys.add(key)
        return True


def benchmark_dedup(urls, special_para=SPECIAL_PARA):
    """Measure exact duplicates and structural URL collisions."""
    keys, raw = set(), set()
    duplicates = collisions = total = 0
    for url in urls:
        total += 1
        key = normalize_url(url, special_para)
        if url in raw:
            duplicates += 1
        elif key in keys:
            collisions += 1
        raw.add(url)
        keys.add(key)
    return dict(
        total=total,
        distinct_keys=len(keys),
        exact_duplicates=duplicates,
        structural_collisions=collisions,
        exact_collisions=total - len(keys),
    )
