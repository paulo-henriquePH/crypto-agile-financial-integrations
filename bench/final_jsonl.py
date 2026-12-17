"""Keep structured observations, never persist malformed log text."""

import json
from collections import Counter


def parse(text):
    rows, failures = [], Counter()

    def reject_constant(_):
        raise ValueError("non-JSON constant")

    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            failures["invalid-json"] += 1
        else:
            if isinstance(value, dict):
                rows.append(value)
            else:
                failures["not-an-object"] += 1
    return {"rows": rows, "invalidRows": sum(failures.values()), "diagnostics": dict(failures)}


def read_logs(compose, service):
    return parse(compose("logs", "--no-log-prefix", service, capture=True))
