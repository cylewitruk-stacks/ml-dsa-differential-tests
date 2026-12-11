# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Regenerate the offline pure ML-DSA fixtures from the pinned NIST sample sets."""

import gzip
import json
from pathlib import Path
from urllib.request import urlopen

REVISION = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REVISION}/gen-val/json-files"


def groups(dataset, filename):
    """Load NIST groups indexed by their upstream identifiers."""
    with urlopen(f"{BASE}/{dataset}/{filename}.json") as response:
        return {g["tgId"]: g for g in json.load(response)["testGroups"]}


def extract(dataset, op):
    """Pair the external, pure prompts with their published answers by group and case ID."""
    results = groups(dataset, "expectedResults")
    for gid, group in groups(dataset, "prompt").items():
        if group["signatureInterface"] != "external" or group["preHash"] != "pure":
            continue
        if op == "sign" and group["keyFormat"] != "seed":
            continue
        answers = {t["tcId"]: t for t in results[gid]["tests"]}
        cases = []
        for t in group["tests"]:
            answer = answers.pop(t["tcId"])
            request = {"op": op, "message": t["message"].lower(), "context": t["context"].lower()}
            if op == "sign":
                request["seed"] = t["seed"].lower()
                if not group["deterministic"]:
                    request["rnd"] = t["rnd"].lower()
                expected = answer["signature"].lower()
            else:
                request.update(pk=t["pk"].lower(), sig=t["signature"].lower())
                expected = answer["testPassed"]
            cases.append({"tcId": t["tcId"], "request": request, "expected": expected})
        if answers:
            raise ValueError(f"{dataset} tgId {gid} has answers without prompts")
        yield {"level": group["parameterSet"].split("-")[-1], "tgId": gid,
               "mode": "verify" if op == "verify" else
                       ("deterministic" if group["deterministic"] else "hedged"),
               "tests": cases}


if __name__ == "__main__":
    fixtures = [*extract("ML-DSA-sigGen-FIPS204-tr1", "sign"),
                *extract("ML-DSA-sigVer-FIPS204", "verify")]
    path = Path(__file__).with_name("vectors.json.gz")
    with path.open("wb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as archive:
        archive.write(json.dumps(fixtures, separators=(",", ":")).encode())
