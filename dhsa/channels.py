"""One representation of recorded request values for matching and evaluation."""

from collections.abc import Mapping
from urllib.parse import parse_qs, unquote, urlsplit


def _flatten(obj, key=""):
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            yield from _flatten(v, f"{key}.{k}" if key else str(k))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _flatten(v, key)
    elif obj is not None and obj != "":
        yield key, str(obj)


def parameters(http):
    """Yield (channel, key, value). Path keys are zero-based segment indices."""
    parsed = urlsplit(http.get("url") or http.get("rel_path") or "")
    segments = http.get("path_segments")
    if segments is None:
        segments = [unquote(s) for s in parsed.path.split("/") if s]
    for i, val in enumerate(segments):
        yield "path", str(i), str(val)
    query = http.get("query_params")
    if query is None:
        query = parse_qs(parsed.query)
        if "form_params" not in http and "json_params" not in http:
            query.update(http.get("params") or {})
    for channel, obj in (
        ("query", query),
        ("form", http.get("form_params")),
        ("json", http.get("json_params")),
    ):
        for key, value in _flatten(obj):
            yield channel, key, value
