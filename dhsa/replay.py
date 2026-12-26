"""In-memory session fixtures for reproducible, offline replay experiments.

No transport, cookies or external tokens. Input/output consists solely of
synthetic channel dictionaries, never a URL, HTTP headers or a sendable request.
"""

from copy import deepcopy
from dataclasses import dataclass

CHANNELS = ("path", "query", "form", "json")
TOKEN_FIELDS = ("_token", "csrf_token", "X-CSRF-TOKEN", "csrf-token")


@dataclass
class FixtureSession:
    generation: int = 0

    def replay(self, channels, *, method="GET", synchronized=None, per_channel=None):
        """Apply shared substitutions first, followed by channel overrides.

        Reserved token fields receive a synthetic generation marker on every
        state-changing step. This models token freshness without network I/O.
        """
        result = deepcopy(channels)
        overrides = per_channel or {}
        if (set(result) | set(overrides)) - set(CHANNELS):
            raise ValueError("expected path/query/form/json fixture channels")
        changing = method.upper() not in {"GET", "HEAD", "OPTIONS"}
        if changing:
            self.generation += 1
        for name, fields in result.items():
            for key in fields:
                if key in TOKEN_FIELDS and changing:
                    fields[key] = f"fixture-{self.generation}"
                elif key in overrides.get(name, {}):
                    fields[key] = overrides[name][key]
                elif synchronized and key in synchronized:
                    fields[key] = synchronized[key]
        return result
