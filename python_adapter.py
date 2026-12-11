# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""One-shot pure Python ML-DSA adapter for the differential suite."""

import json
import sys

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87


def run(scheme, request):
    """Use the public pure ML-DSA API with raw binary messages and contexts."""
    message = bytes.fromhex(request["message"])
    context = bytes.fromhex(request["context"])
    if request["op"] == "sign":
        pk, sk = scheme.key_derive(bytes.fromhex(request["seed"]))
        try:
            sig = scheme.sign(sk, message, context, deterministic=True)
        except ValueError as error:
            if len(context) > 255 and str(error).startswith("ctx bytes must have length at most 255"):
                return None
            raise
        return {"pk": pk.hex(), "sk": sk.hex(), "sig": sig.hex()}
    if request["op"] == "verify":
        pk = bytes.fromhex(request["pk"])
        sig = bytes.fromhex(request["sig"])
        try:
            return scheme.verify(pk, message, sig, context)
        except ValueError as error:
            if len(context) > 255 and str(error).startswith("ctx bytes must have length at most 255"):
                return False
            if str(error) == "PK packed bytes is of the wrong length":
                return False
            raise
    raise ValueError(f"Unknown operation {request['op']}")


if __name__ == "__main__":
    scheme = {"44": ML_DSA_44, "65": ML_DSA_65, "87": ML_DSA_87}[sys.argv[1]]
    json.dump([run(scheme, r) for r in json.load(sys.stdin)], sys.stdout)
