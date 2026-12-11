# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the differential suite in reproducible shards and checkpoint successful results."""

import argparse
import concurrent.futures
import fcntl
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LEVELS = ("44", "65", "87")


def run_shard(output, level, seed, runs):
    """Save the complete test log; return the input digest only after a successful exit."""
    log = output / f"{level}-{seed}.log"
    cmd = ["node", "suite.mjs", "--batch", "--level", level, "--runs", str(runs), f"--seed={seed}"]
    with log.open("w") as stream:
        result = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"Shard failed. See {log}. Replay with {' '.join(cmd)}")
    row = json.loads(log.read_text().splitlines()[-1])
    if (row["level"], row["seed"], row["passed"]) != (level, seed, runs):
        raise ValueError(f"Incomplete shard result in {log}")
    return row


def main():
    """Resume the selected campaign and append one verified result per finished shard."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True, help="first signed 32-bit shard seed")
    parser.add_argument("--shards", type=int, default=100, help="shards per parameter set")
    parser.add_argument("--runs", type=int, default=1000, help="cases per shard")
    parser.add_argument("--jobs", type=int, default=min(12, os.cpu_count() or 1))
    args = parser.parse_args()
    if min(args.runs, args.shards, args.jobs) < 1:
        parser.error("--runs, --jobs and --shards must be positive")
    if not -(2**31) <= args.seed <= 2**31 - args.shards:
        parser.error("shard seeds must fit in signed 32-bit integers")
    output = ROOT / "runs" / f"{args.seed}-{args.shards}x{args.runs}"
    output.mkdir(parents=True, exist_ok=True)
    jobs = [(level, args.seed + i) for i in range(args.shards) for level in LEVELS]
    with (output / "completed.jsonl").open("a+") as ledger:
        fcntl.flock(ledger, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger.seek(0)
        rows = [json.loads(line) for line in ledger]
        done = {(r["level"], r["seed"]) for r in rows}
        if len(done) != len(rows) or not done.issubset(jobs) or any(r["passed"] != args.runs for r in rows):
            raise ValueError(f"Unexpected checkpoint data in {ledger.name}")
        print(f"Campaign {output}: {len(done)} of {len(jobs)} shards complete", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = [pool.submit(run_shard, output, level, seed, args.runs)
                       for level, seed in jobs if (level, seed) not in done]
            try:
                for future in concurrent.futures.as_completed(futures):
                    row = future.result()
                    print(json.dumps(row), file=ledger, flush=True)
                    print(f"ML-DSA-{row['level']} seed {row['seed']}: {row['passed']} passed", flush=True)
            finally:
                for future in futures:
                    future.cancel()


if __name__ == "__main__":
    main()
