"""RespSim baseline: HTTP status-class and normalized response-body similarity.

Faithful response-similarity oracle (LogicScope / DetLogic / Kushnir):

* Only successful HTTP responses (``0 < status < 400``) can confirm a finding.
* ``2xx`` responses are compared by normalized body similarity.
* ``3xx`` responses are compared by their normalized redirect target (resolved
  ``Location`` path plus non-volatile query parameter names).  Redirects to a
  login/auth/error page that the legitimate request did not use are rejected.
"""

import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..oracle import _binary, _public_surface, _similarity, _status

_VOLATILE_QUERY_KEYS = frozenset(
    {
        "_",
        "_token",
        "csrf",
        "csrf_token",
        "csrftoken",
        "nonce",
        "timestamp",
        "ts",
        "time",
        "t",
        "sid",
        "sessionid",
        "session_id",
    }
)

_LOGIN_OR_ERROR = re.compile(
    r"(?:^|[/?&._=#-])"
    r"(?:login|logon|signin|sign-in|sign_in|logout|signout|sign-out|"
    r"auth|error|denied|forbidden|unauthori[sz]ed|permissiondenied|"
    r"access[_-]?denied|not[_-]?found|404|403)"
    r"(?:$|[/?&._=#-])",
    re.I,
)


def _valid_status(status):
    return 0 < status < 400


def _header(http, name):
    headers = http.get("response_headers") or http.get("headers") or {}
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == name.lower():
                return value
    return None


def _location(http):
    value = http.get("location")
    if value:
        return str(value)
    return _header(http, "location")


def _redirect_target(http):
    location = _location(http)
    if not location:
        return None
    base = http.get("url") or http.get("rel_path") or ""
    target = urljoin(str(base), location)
    parts = urlsplit(target)
    path = re.sub(r"/+", "/", parts.path or "/")
    if path != "/":
        path = path.rstrip("/")
    keys = tuple(
        sorted(
            key.lower()
            for key, _ in parse_qsl(parts.query, keep_blank_values=True)
            if key.lower() not in _VOLATILE_QUERY_KEYS
        )
    )
    return (parts.scheme.lower(), parts.netloc.lower(), path, keys)


def _login_or_error(http):
    location = _location(http)
    if not location:
        return False
    base = http.get("url") or http.get("rel_path") or ""
    target = urljoin(str(base), location)
    parts = urlsplit(target)
    text = (parts.path or "") + "?" + (parts.query or "")
    return bool(_LOGIN_OR_ERROR.search(text))


def resp_sim(case, threshold=0.75):
    if _public_surface(case):
        return _binary(False, "O1", "public_surface", public_surface=True)
    legit_status = _status(case.legit_http)
    attack_status = _status(case.attack_http)
    valid_status = _valid_status(legit_status) and _valid_status(attack_status)
    same_class = legit_status // 100 == attack_status // 100

    if not valid_status or not same_class:
        return _binary(
            False,
            "O1",
            "http_similarity",
            similarity=_similarity(case),
            same_class=same_class,
            valid_status=valid_status,
            legit_status=legit_status,
            attack_status=attack_status,
            threshold=threshold,
        )

    if legit_status // 100 == 3:
        legit_target = _redirect_target(case.legit_http)
        attack_target = _redirect_target(case.attack_http)
        legit_error = _login_or_error(case.legit_http)
        attack_error = _login_or_error(case.attack_http)
        same_target = legit_target is not None and legit_target == attack_target
        confirmed = same_target and not (attack_error and not legit_error)
        return _binary(
            confirmed,
            "O1",
            "redirect_similarity",
            same_class=same_class,
            valid_status=valid_status,
            legit_status=legit_status,
            attack_status=attack_status,
            legit_location=legit_target,
            attack_location=attack_target,
            attack_login_or_error=attack_error,
            legit_login_or_error=legit_error,
            same_location=same_target,
            threshold=threshold,
        )

    similarity = _similarity(case)
    return _binary(
        similarity >= threshold,
        "O1",
        "http_similarity",
        similarity=similarity,
        same_class=same_class,
        valid_status=valid_status,
        legit_status=legit_status,
        attack_status=attack_status,
        threshold=threshold,
    )
