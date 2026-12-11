# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Regenerate the offline pure ML-DSA fixtures from the pinned Wycheproof vectors."""

import json
from pathlib import Path
from urllib.request import urlopen

REVISION = "c0cfeee0654850a5f407628a00381e6e685227cd"
ROOT = f"https://raw.githubusercontent.com/C2SP/wycheproof/{REVISION}"
BASE = f"{ROOT}/testvectors_v1"
LEVELS = ("44", "65", "87")


def groups(level, kind):
    """Load one upstream file with the name used in failure reports."""
    name = f"mldsa_{level}_{kind}_test.json"
    with urlopen(f"{BASE}/{name}") as response:
        return name, json.load(response)["testGroups"]


def case(test, request, expected, **extra):
    """Keep the upstream ID, flags and comment so a failure names the targeted pitfall."""
    if test["result"] not in ("valid", "invalid"):
        raise ValueError(f"tcId {test['tcId']} has unsupported result {test['result']}")
    return {"tcId": test["tcId"], "flags": test["flags"], "comment": test["comment"],
            "request": request, "expected": expected, **extra}


def verify(level):
    """Every verification case maps to a verdict on a packed key, signature, message and context."""
    name, upstream = groups(level, "verify")
    tests = [case(t, {"op": "verify", "pk": g["publicKey"], "sig": t["sig"],
                      "message": t["msg"], "context": t.get("ctx", "")},
                  t["result"] == "valid")
             for g in upstream for t in g["tests"]]
    yield {"level": level, "file": name, "mode": "verify", "tests": tests}


def sign(level):
    """Pair seed-format signing cases with exact signature bytes, or null for a rejected context."""
    name, upstream = groups(level, "sign_seed")
    modes = {"deterministic": [], "hedged": []}
    for g in upstream:
        # The adapter protocol fixes the seed at 32 bytes, so wrong-length seeds have no encoding.
        if len(g["privateSeed"]) != 64:
            continue
        for t in g["tests"]:
            # Sign_internal cases supply mu in place of a message. The protocol has no such request.
            if "msg" not in t:
                continue
            request = {"op": "sign", "seed": g["privateSeed"], "message": t["msg"],
                       "context": t.get("ctx", "")}
            if t.get("rnd"):
                request["rnd"] = t["rnd"]
            expected = t["sig"] if t["result"] == "valid" else None
            modes["hedged" if "rnd" in request else "deterministic"].append(
                case(t, request, expected, pk=g["publicKey"]))
    for mode, tests in modes.items():
        yield {"level": level, "file": name, "mode": mode, "tests": tests}


def dump(fixtures, path):
    """Write one test case per line so a revision bump is a readable diff."""
    def compact(value):
        return json.dumps(value, separators=(",", ":"))
    groups = []
    for group in fixtures:
        header = compact({key: value for key, value in group.items() if key != "tests"})
        cases = ",\n".join(compact(test) for test in group["tests"])
        groups.append(f'{header[:-1]},"tests":[\n{cases}\n]}}')
    # Path.write_text only accepts newline from Python 3.10.
    with path.open("w", encoding="utf-8", newline="\n") as out:
        out.write("[\n" + ",\n".join(groups) + "\n]\n")


if __name__ == "__main__":
    fixtures = [group for level in LEVELS for group in (*sign(level), *verify(level))]
    dump(fixtures, Path(__file__).with_name("vectors.json"))
    # Apache-2.0 section 4(a): ship the license from the same revision as the vectors.
    with urlopen(f"{ROOT}/LICENSE") as response:
        Path(__file__).with_name("LICENSE").write_bytes(response.read())
