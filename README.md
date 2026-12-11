# ml-dsa-differential-tests

Cross-language differential tests for FIPS 204 ML-DSA, with NIST vectors and reproducible property tests.

This standalone suite checks pure FIPS 204 ML-DSA-44, ML-DSA-65 and ML-DSA-87. It exercises the external signing interface on the original message and binary context. A candidate implementation can join the same tests through the adapter protocol below. [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)

## Implementation map

| Implementation | Language | Deterministic keygen and signing | Signing with supplied randomness | Verifies all signatures |
| ---- | ---- | ---- | ---- | ---- |
| RustCrypto ml-dsa 0.1.3 | Rust | Yes | Yes | Yes |
| fips204 0.5.0 | Rust | Yes | Yes | Yes |
| Cloudflare CIRCL 1.6.3 | Go | Yes | | Yes |
| noble-post-quantum 0.7.0 | JavaScript | Yes | Yes | Yes |
| dilithium-py 1.4.0 | Python | Yes | | Yes |
| OpenSSL libcrypto 3.5+ | C | Yes | Yes | Yes |
| Bouncy Castle bcprov-jdk18on 1.87 | Java | Yes | Yes | Yes |

The C adapter links to the local libcrypto and uses its EVP interface. The Java adapter calls Bouncy Castle's lightweight `MLDSASigner` directly. Both pass the original bytes and context to the library. [OpenSSL ML-DSA signature API](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)

## Run

On macOS or Linux, install the repository Rust toolchain, Node 20.19+ with npm, Go 1.24+, Python 3.9+ with venv and pip, a C11 compiler, pkg-config, and a JDK 17+ with `java` and `javac` on PATH. The C build uses the libcrypto (OpenSSL 3.5+) and json-c development packages selected by pkg-config. Run `pkg-config --modversion libcrypto json-c` to check the selected versions. The first Java build downloads the pinned Bouncy Castle and Gson jars from Maven Central, checks their SHA-256 digests, and caches them under `java/build/`.

```sh
npm ci
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm run build
npm test
```

The default run checks all seven implementations, with 20 generated cases per parameter set plus fixed cases. Use a seed to repeat a campaign or select one parameter set for a longer run.

```sh
npm test -- --level 65 --runs 200 --seed 204
```

## Nightly CI

GitHub Actions runs all seven backends and all three parameter sets at **02:17 UTC** each night. Each run draws a fresh signed 32-bit seed, records the commit and replay command in the job summary, and uploads the test log. Each level runs its fixed checks and 1,000 generated cases with the same seed. The Actions tab also supports manual runs. [Workflow](.github/workflows/nightly.yml)

## Larger campaigns and input audits

Use batch mode to group independent requests to a backend. The ordinary and batch runners use the same generator and assertions. A failed batch triggers a single-case replay of its seed for fast-check shrinking. The failed batch still fails the run if the individual replay succeeds.

```sh
npm test -- --batch --runs 1000 --seed=204
npm run campaign -- --seed 204000000 --shards 100 --runs 1000 --jobs 12
npm run audit -- runs/204000000-100x1000/completed.jsonl
```

The campaign command uses consecutive seeds, writes one log per level and seed, and checkpoints completed shards in `runs/`. Repeat the command with the same checkout and adapters to resume. Use a fresh run directory or a new seed after changing implementations. The audit regenerates the signed inputs and compares their SHA-256 digests with the recorded values.

The December 2026 campaign passed 100,000 generated cases per level across all seven implementations. Its 100,000 distinct seed/message/context tuples were shared across levels.

## Properties and oracles

- For each 32-byte seed, every producer must emit identical packed public keys, expanded secret keys and deterministic signatures, with the FIPS lengths for that parameter set.
- With independently generated 32-byte signing randomness, RustCrypto, noble, fips204, OpenSSL and Bouncy Castle must again produce identical signatures. All seven verifiers check both the deterministic and hedged outputs. Once producer bytes match, each verifier only needs to check each distinct signature once.
- Every verifier must reject a changed key, message, context or signature, as well as truncated and extended key and signature encodings. Fixed cases cover empty inputs, a 255-byte binary context and rejection of a 256-byte context for both signing and verification. Generated messages range up to 4096 bytes and include lengths around the 136-byte SHAKE256 rate.
- Each backend also runs published examples. For each level, `vectors.json` records SHA-256 fingerprints of the raw public and expanded secret keys from the first ACVP keyGen case and the raw deterministic signature from the first Wycheproof seed-sign case. Case IDs and inputs are included. The exact upstream files are preserved in [CIRCL's ACVP vectors](https://github.com/cloudflare/circl/tree/v1.6.3/sign/mldsa/testdata/ML-DSA-keyGen-FIPS204) and [CIRCL's Wycheproof vectors](https://github.com/cloudflare/circl/tree/v1.6.3/sign/schemes/testdata/wycheproof).

### NIST signing and verification cases

The default run reads `acvp/vectors.json.gz` offline and compares each answer directly with NIST's expected result. The fixture contains every external, pure sigVer case and every external, pure **seed-format** sigGen case at ACVP-Server commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. The selection matches the adapter's seed-based key interface. [Signing vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204-tr1) · [Verification vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204)

| Operation | NIST cases per parameter set | Expected result | Implementations |
| ---- | ----: | ---- | ---- |
| Deterministic signing | 15 | Exact signature bytes | All seven |
| Hedged signing | 15 | Exact signature bytes using NIST's `rnd` | RustCrypto, fips204, noble, OpenSSL, Bouncy Castle |
| Verification | 15 | 3 accept and 12 reject | All seven |

RustCrypto's hedged cases call the public `sign_randomized` method with a test RNG that reads the supplied 32 bytes. A NIST mismatch reports the backend, parameter set, operation, group ID and case ID. Run `python3 acvp/import_vectors.py` from this directory to regenerate the fixture from the pinned upstream prompts and expected results.

### Replay

fast-check shrinks a failing generated case and prints two replay commands. The first carries the literal minimized seed, signing randomness, message, context and mutation bit. The second uses fast-check's seed and shrink path with the pinned generator. Preserve the literal case when adding a regression across generator changes. Fixed examples can be repeated with `--level`.

## Add a candidate implementation

Pass an adapter executable to run it alongside all seven implementations. Relative executable paths containing a slash resolve from this directory.

```sh
npm test -- --candidate /path/to/stacks-ml-dsa-adapter
```

The driver invokes the executable with one argument (`44`, `65` or `87`). It writes a JSON array to stdin and expects a JSON array of answers in the same order on stdout. All byte strings use lowercase hex. Each request uses one of two operations.

| Operation | Input fields | Answer |
| ---- | ---- | ---- |
| `sign` | `seed` (32 bytes), `message`, `context` | Object with `pk`, `sk` (FIPS expanded encoding) and `sig`, using zero signing randomness. Return JSON `null` when the library rejects an overlong context. |
| `verify` | `pk`, `sig`, `message`, `context` | JSON boolean for the library's verification or decoding result. |

Each request includes its operation in the `op` field. The five fixed-randomness signers also accept `rnd` on signing requests. The driver sends candidate adapters deterministic signing requests and both kinds of signature for verification. An unexpected adapter error should exit nonzero and write diagnostics to stderr.

The suite covers primitive interoperability. HashML-DSA, Stacks transaction serialization and consensus activation require separate test inputs when those interfaces are defined.
