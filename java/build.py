# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fetch the pinned Java adapter dependencies and compile against Java 17."""

import hashlib
import os
from pathlib import Path
import subprocess
from urllib.request import urlopen


def jar(artifact, sha256):
    """Reuse a verified jar or fetch the exact release from Maven Central."""
    target = Path("java/build") / artifact.rsplit("/", 1)[1]
    if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != sha256:
        with urlopen(f"https://repo.maven.apache.org/maven2/{artifact}") as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise ValueError(f"SHA-256 mismatch for {artifact}")
        target.write_bytes(data)
    return str(target)


if __name__ == "__main__":
    build = Path("java/build")
    build.mkdir(exist_ok=True)
    deps = [
        jar("org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar",
            "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa"),
        jar("com/google/code/gson/gson/2.15.0/gson-2.15.0.jar",
            "96d3dd843dc2911de01cdabcd50064cb9e860353102a0a78c96fd833d396fc7d"),
    ]
    classpath = os.pathsep.join(deps)
    subprocess.run(["javac", "--release", "17", "-cp", classpath, "-d", str(build),
                    "java/BouncyCastleAdapter.java"], check=True)
    # Pin the runtime classpath too, even if a previous release remains in the cache.
    (build / "classpath.args").write_text(f"-cp\n{build}{os.pathsep}{classpath}\n")
