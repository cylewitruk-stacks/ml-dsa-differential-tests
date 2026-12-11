# ml-dsa-differential-tests

Compare seven implementations of **ML-DSA-44, ML-DSA-65, and ML-DSA-87** using generated inputs and published test vectors. The suite exercises pure ML-DSA signing and verification on the original message and binary context. [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)

## Cross-library coverage

| Signing mode | Coverage per generated case |
| ---- | ---- |
| Deterministic | **7 signers × 7 verifiers** using the same key seed, message, and context |
| Hedged | **5 signers × 7 verifiers** with an additional 32 bytes of shared signing randomness |

For example, OpenSSL verifies RustCrypto `ml-dsa` signatures, and RustCrypto verifies OpenSSL signatures. The suite first requires byte-identical signatures from all signers in each mode. Every verifier then checks one copy of the agreed bytes.

## Implementations tested

All seven support deterministic signing and verify both signature types. Five adapters also accept caller-supplied signing randomness.

| Language | Implementation | Accepts signing randomness |
| ---- | ---- | ---- |
| Rust | RustCrypto `ml-dsa` 0.1.3 | Yes |
| Rust | `fips204` 0.5.0 | Yes |
| Go | Cloudflare CIRCL 1.6.3 | No |
| JavaScript | `@noble/post-quantum` 0.7.0 | Yes |
| Python | `dilithium-py` 1.5.1 | No |
| C | OpenSSL libcrypto 3.5+ (EVP) | Yes |
| Java | Bouncy Castle `bcprov-jdk18on` 1.87 (`MLDSASigner`) | Yes |

## Run locally

On macOS or Linux, install the following prerequisites.

- **Toolchains.** Node 20.19+ with npm, the [pinned Rust toolchain](rust-toolchain.toml), Go 1.24+, Python 3.9+ with venv and pip, and JDK 17+.
- **Native dependencies.** A C11 compiler, pkg-config, and development packages for OpenSSL 3.5+ and json-c. Check with `pkg-config --modversion libcrypto json-c`.

```sh
npm ci
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm run build
npm test
```

The default run checks the fixed cases and **20 generated cases per parameter set**. This example runs 200 repeatable cases for ML-DSA-65.

```sh
npm test -- --level 65 --runs 200 --seed 204
```

To run without a backend you cannot build, skip it by name. The result lines report the reduced backend count. This example runs without a JDK.

```sh
npm run build:rust && npm run build:go && npm run build:c
npm test -- --skip bouncycastle
```

## What gets checked

- **Keys and signatures.** Compare packed public keys, expanded secret keys, and deterministic signatures byte for byte. Check their FIPS lengths and compare hedged signatures across the five supporting libraries.
- **Invalid inputs.** Every verifier must reject an altered key, message, context, or signature, plus truncated or extended keys and signatures.
- **Boundaries.** Cover empty inputs, messages up to 4,096 bytes (including 135, 136, and 137 bytes around the SHAKE256 rate), and binary contexts up to 255 bytes. Signing and verification must reject a 256-byte context.

### NIST vectors

Each parameter set runs **45 offline cases** against NIST’s published answers.

| Operation | Cases per set | Expected result | Libraries |
| ---- | ---- | ---- | ---- |
| Deterministic signing | 15 | Exact signature bytes | 7 |
| Hedged signing | 15 | Exact signature bytes with NIST’s randomness | 5 |
| Verification | 15 | 3 accept, 12 reject | 7 |

<details>
<summary>Vector sources and regeneration</summary>

- [NIST fixture](fixtures/acvp/vectors.json) includes all external, pure verification cases and seed-format signing cases from the pinned ACVP revision. Failures report the implementation, parameter set, operation, group ID, and case ID. [Signing source](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204-tr1) · [Verification source](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204)
- [Additional known answers](vectors.json) record SHA-256 fingerprints of the first ACVP key-generation and Wycheproof seed-sign cases for each parameter set. [ACVP source](https://github.com/cloudflare/circl/tree/v1.6.3/sign/mldsa/testdata/ML-DSA-keyGen-FIPS204) · [Wycheproof source](https://github.com/cloudflare/circl/tree/v1.6.3/sign/schemes/testdata/wycheproof)

Regenerate the NIST fixture with the importer.

```sh
python3 fixtures/acvp/import_vectors.py
```

</details>

### Wycheproof vectors

Each parameter set also runs Wycheproof's crafted edge cases offline. They target invalid hint encodings, out-of-range signature coefficients, rejection-loop boundaries, signing that needs many iterations, and wrong-length keys and signatures.

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | Expected result | Libraries |
| ---- | ---- | ---- | ---- | ---- | ---- |
| Deterministic signing | 74 | 84 | 75 | Exact signature and public key bytes. One case per set must reject a 256-byte context | 7 |
| Hedged signing | 1 | 1 | 1 | Exact signature bytes with Wycheproof's randomness | 5 |
| Hedged signing with zero randomness | 74 | 84 | 75 | The deterministic signing answers, reproduced through the randomized signing interface with 32 zero bytes | 5 |
| Verification | 180 | 210 | 241 | Published verdict: 77, 79, and 71 accept; the rest reject | 7 |
| Verification of signing vectors | 3 | 9 | 9 | Accept each distinct published signature that the verification file lacks, including the hedged ones | 7 |

<details>
<summary>Vector source, exclusions, and regeneration</summary>

- [Wycheproof fixture](fixtures/wycheproof/vectors.json) includes every verification case and every seed-format signing case the adapter protocol can express, from the pinned revision. Failures report the implementation, parameter set, upstream file, case ID, flags, and comment. The vectors are copyright The Wycheproof Authors and licensed under Apache-2.0. The fixture directory includes the [license](fixtures/wycheproof/LICENSE) and a [notice of changes](fixtures/wycheproof/README.md). [Source](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1)
- **Not imported.** `Sign_internal` cases that supply μ in place of a message, seeds that are not 32 bytes, and the expanded-key signing files (`mldsa_*_sign_noseed_test.json`). The adapter protocol has no request for these.

Regenerate the Wycheproof fixture with the importer.

```sh
python3 fixtures/wycheproof/import_vectors.py
```

</details>

## CI, nightly runs, and larger campaigns

**Pull request CI** runs every fixed NIST and Wycheproof vector plus 20 generated cases per parameter set across all seven implementations, with the fixed seed 204. It runs on x86-64 and 64-bit Arm. [Workflow](.github/workflows/pull-request.yml)

**Nightly CI** runs 1,000 generated cases per parameter set plus fixed cases at 02:17 UTC, on x86-64 and 64-bit Arm. Each architecture draws its own fresh seed, records the commit and replay command in the job summary, and uploads the log. Manual runs are available in Actions. [Workflow](.github/workflows/nightly.yml)

**Local batch run.** Exercise the same generator and checks at nightly scale with a repeatable seed.

```sh
npm test -- --batch --runs 1000 --seed=204
```

**Resumable campaign.** Run 100 shards of 1,000 cases per parameter set. Repeat the command with the same checkout and adapters to resume from the checkpoints in `runs/`. Use a new seed after changing implementations.

```sh
npm run campaign -- --seed 204000000 --shards 100 --runs 1000 --jobs 12
```

**Audit the inputs.** Regenerate each shard, verify its recorded SHA-256 digest, and count distinct signing inputs.

```sh
npm run audit -- runs/204000000-100x1000/completed.jsonl
```

The December 2026 campaign passed all 300,000 generated cases. Each of the three parameter sets used the same 100,000 distinct key-seed, message, and context combinations.

## Replay a failure

fast-check shrinks a failing generated input and prints two commands.

- **`--case`** replays the minimized input directly. Save this form for a regression test that survives generator changes.
- **`--seed` and `--path`** reproduce the failure with the pinned generator.

A failed batch automatically reruns individual cases for shrinking. A batch-only failure still fails the run. For fixed cases, rerun the reported parameter set with `--level`.

## Add an implementation

Pass an adapter executable to test it alongside the seven built-in implementations.

```sh
npm test -- --candidate /path/to/adapter
```

<details>
<summary>Adapter protocol</summary>

The executable receives one argument (`44`, `65`, or `87`). Read a JSON array from stdin and write one answer per request, in order, as a JSON array on stdout. Encode bytes as lowercase hex.

| `op` | Input fields | Answer |
| ---- | ---- | ---- |
| `sign` | `seed` (32 bytes), `message`, `context` | `{pk, sk, sig}` using the expanded secret-key encoding and zero signing randomness. Return `null` for an overlong context. |
| `verify` | `pk`, `sig`, `message`, `context` | JSON boolean for acceptance or rejection. |

Candidates receive deterministic signing requests and verify both signature types. The five built-in hedged signers also accept `rnd`. On an unexpected error, write diagnostics to stderr and exit nonzero.

</details>
