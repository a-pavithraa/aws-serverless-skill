#!/usr/bin/env python3
"""Score review.py output for the planted sandbox against expected.json: recall, precision, exact match.

Usage: python score.py FINDINGS_JSON admin|client_shaped
Findings on resources outside the fixture (names not starting with arv-) are listed, not scored.
Exit 0 only when the planted set is found exactly, tiers included.
"""

import json
import sys
from fnmatch import fnmatch
from pathlib import Path

HERE = Path(__file__).resolve().parent


def expected_for(caller):
    data = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
    rows = {tuple(r) for r in data["admin"]}
    if caller == "client_shaped":
        rows -= {tuple(r) for r in data["client_shaped"]["remove"]}
        rows |= {tuple(r) for r in data["client_shaped"]["add"]}
    owners = data["admin_owners"] if caller == "admin" else {}
    return rows, owners


def score(report, caller):
    expected, owners = expected_for(caller)
    found = [(f["rule"], f["name"], f["tier"]) for f in report["findings"]]
    inside = [f for f in found if f[1].startswith(("arv-", "/aws/lambda/arv-"))]
    matched = {e for e in expected if any(f[0] == e[0] and fnmatch(f[1], e[1]) and f[2] == e[2] for f in inside)}
    true_pos = [f for f in inside if any(f[0] == e[0] and fnmatch(f[1], e[1]) and f[2] == e[2] for e in expected)]
    owner_misses = []
    for name, want in owners.items():
        got = [f for f in report["findings"] if f["name"] == name]
        if not got or not any(want in (f["owner"], f["owner_source"]) or f["owner_source"].startswith(want) for f in got):
            owner_misses.append((name, want, [(f["owner"], f["owner_source"]) for f in got]))
    return {
        "recall": len(matched) / len(expected) if expected else 1.0,
        "precision": len(true_pos) / len(inside) if inside else 1.0,
        "missed": sorted(expected - matched),
        "unexpected": sorted(set(inside) - set(true_pos)),
        "outside": sorted(set(found) - set(inside)),
        "owner_misses": owner_misses,
    }


def main(argv):
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    result = score(report, argv[2])
    print(f"recall {result['recall']:.2f}  precision {result['precision']:.2f}")
    for key in ("missed", "unexpected", "owner_misses", "outside"):
        for row in result[key]:
            print(f"  {key}: {row}")
    exact = not (result["missed"] or result["unexpected"] or result["owner_misses"])
    print("EXACT" if exact else "NOT EXACT")
    return 0 if exact else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
