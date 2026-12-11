// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Differential properties for the pure ML-DSA external interface in FIPS 204.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { caseInputs, generatedCases, hex, sizes } from './inputs.mjs';
import fc from 'fast-check';

const root = fileURLToPath(new URL('.', import.meta.url));
const vectors = JSON.parse(readFileSync(new URL('vectors.json', import.meta.url)));
const acvp = JSON.parse(readFileSync(new URL('fixtures/acvp/vectors.json', import.meta.url)));
const wycheproof = JSON.parse(readFileSync(new URL('fixtures/wycheproof/vectors.json', import.meta.url)));
// Cases per parameter set in the pinned Wycheproof revision that the adapter protocol can express.
const wycheproofCounts = {
  44: { deterministic: 74, hedged: 1, verify: 180, signedOnly: 3 },
  65: { deterministic: 84, hedged: 1, verify: 210, signedOnly: 9 },
  87: { deterministic: 75, hedged: 1, verify: 241, signedOnly: 9 },
};
const batchDir = mkdtempSync(join(tmpdir(), 'ml-dsa-batch-'));
const batchFile = join(batchDir, 'requests.json');
process.on('exit', () => rmSync(batchDir, { recursive: true, force: true }));
const schemes = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };
const { values } = parseArgs({ options: {
  batch: { type: 'boolean' },
  runs: { type: 'string', default: '20' }, seed: { type: 'string' },
  path: { type: 'string' }, level: { type: 'string' },
  candidate: { type: 'string' }, case: { type: 'string' },
  skip: { type: 'string', multiple: true },
} });

/** Hash the decoded bytes for comparison to the published fixture fingerprints. */
const digest = (encoded) => createHash('sha256').update(Buffer.from(encoded, 'hex')).digest('hex');

/** Execute one JSON batch. Crashes, protocol errors and missing binaries fail the run. */
function external(command, ...args) {
  return (level, requests) => {
    // Large vector batches previously stalled while a child waited for piped stdin.
    writeFileSync(batchFile, JSON.stringify(requests));
    const fd = openSync(batchFile, 'r');
    let child;
    try {
      child = spawnSync(command, [...args, String(level)], {
        cwd: root, stdio: [fd, 'pipe', 'pipe'], encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
      });
    } finally {
      closeSync(fd);
    }
    if (child.error) throw child.error;
    if (child.status !== 0) throw Error(`${command} ${args} exited ${child.status ?? child.signal}\n${child.stderr}`);
    const answers = JSON.parse(child.stdout);
    assert.ok(Array.isArray(answers) && answers.length === requests.length, `${command} response count`);
    return answers;
  };
}

/** Run noble in-process, preserving the external API's context framing. */
function noble(level, requests) {
  const scheme = schemes[level];
  return requests.map((r) => {
    const message = Buffer.from(r.message, 'hex');
    const context = Buffer.from(r.context, 'hex');
    if (r.op === 'sign') {
      const { publicKey, secretKey } = scheme.keygen(Buffer.from(r.seed, 'hex'));
      const extraEntropy = r.rnd ? Buffer.from(r.rnd, 'hex') : false;
      try {
        const signature = scheme.sign(message, secretKey, { context, extraEntropy });
        return { pk: hex(publicKey), sk: hex(secretKey), sig: hex(signature) };
      } catch (error) {
        if (error instanceof RangeError && error.message === 'context should be 255 bytes or less') return null;
        throw error;
      }
    }
    assert.equal(r.op, 'verify');
    const pk = Buffer.from(r.pk, 'hex');
    try {
      return scheme.verify(Buffer.from(r.sig, 'hex'), message, pk, { context });
    } catch (error) {
      if (error instanceof RangeError && error.message === 'context should be 255 bytes or less') return false;
      // noble throws on key length while its signature parser returns false.
      if (pk.length !== scheme.lengths.publicKey && error instanceof RangeError &&
          error.message.startsWith('"publicKey" expected')) return false;
      throw error;
    }
  });
}

const rust = './rust/target/release/ml-dsa-test-adapter';
const backends = {
  noble, rustcrypto: external(rust, 'rustcrypto'), fips204: external(rust, 'fips204'),
  openssl: external('./c/openssl-adapter'),
  bouncycastle: external('java', '@java/build/classpath.args', 'BouncyCastleAdapter'),
  circl: external('./go/circl-adapter'), 'dilithium-py': external('./.venv/bin/python', 'python_adapter.py'),
};
const fixedRandomness = new Set(['noble', 'rustcrypto', 'fips204', 'openssl', 'bouncycastle']);
if (values.candidate) backends.candidate = external(values.candidate);
// An explicit opt-out for a backend that cannot be built locally. noble stays as the reference.
const skipped = values.skip ?? [];
for (const name of skipped) {
  assert.ok(name !== 'noble' && Object.hasOwn(backends, name),
    `--skip expects one of ${Object.keys(backends).filter(key => key !== 'noble').join(', ')}`);
  delete backends[name];
  fixedRandomness.delete(name);
}
if (skipped.length) console.warn(`Skipping ${skipped.join(', ')}: results cover ${Object.keys(backends).length} backends`);

/** Flip exactly one bit, preserving encoded length. */
function flip(encoded, bit) {
  const bytes = Buffer.from(encoded, 'hex');
  bytes[Math.floor(bit / 8) % bytes.length] ^= 1 << (bit % 8);
  return hex(bytes);
}

/** Check published key and signature fingerprints independently for every backend. */
function knownAnswers(level) {
  const { keygen, sign } = vectors[level];
  for (const [name, run] of Object.entries(backends)) {
    const [keys, signed, invalidSign] = run(level, [
      { op: 'sign', seed: keygen.seed, message: '', context: '' },
      { op: 'sign', seed: sign.seed, message: sign.message, context: sign.context },
      { op: 'sign', seed: sign.seed, message: sign.message, context: '00'.repeat(256) },
    ]);
    assert.equal(invalidSign, null, `${name} ML-DSA-${level} must reject signing with a 256-byte context`);
    const [invalidVerify] = run(level, [{
      op: 'verify', pk: signed.pk, sig: signed.sig, message: sign.message, context: '00'.repeat(256),
    }]);
    assert.equal(invalidVerify, false, `${name} ML-DSA-${level} must reject verification with a 256-byte context`);
    for (const field of ['pk', 'sk']) {
      assert.equal(digest(keys[field]), keygen[field], `${name} ML-DSA-${level} ACVP tcId ${keygen.tcId} ${field}`);
    }
    assert.equal(digest(signed.sig), sign.sig, `${name} ML-DSA-${level} Wycheproof tcId ${sign.tcId} sig`);
  }
}

/** Compare each backend directly with NIST's signature bytes or verification verdict. */
function acvpAnswers(level) {
  const groups = acvp.filter(group => group.level === level);
  const counts = { deterministic: 0, hedged: 0, verify: 0 };
  for (const { tgId, mode, tests } of groups) {
    counts[mode] += tests.length;
    const requests = tests.map(test => test.request);
    for (const [name, run] of Object.entries(backends)) {
      if (mode === 'hedged' && !fixedRandomness.has(name)) continue;
      const answers = run(level, requests);
      tests.forEach(({ tcId, expected }, i) => {
        const actual = mode === 'verify' ? answers[i] : answers[i]?.sig;
        assert.ok(actual === expected, `${name} ML-DSA-${level} ACVP ${mode} tgId ${tgId} tcId ${tcId}`);
      });
    }
  }
  assert.deepEqual(counts, { deterministic: 15, hedged: 15, verify: 15 }, 'pinned ACVP case counts');
  console.log(`ML-DSA-${level} ACVP: ${counts.deterministic} deterministic signing and ${counts.verify} verification cases passed across ${Object.keys(backends).length} backends; ${counts.hedged} hedged signing cases passed across ${fixedRandomness.size}`);
}

/** Check each backend against Wycheproof's crafted edge cases: exact signatures, rejections and verdicts. */
function wycheproofAnswers(level) {
  const groups = wycheproof.filter(group => group.level === level);
  const counts = { deterministic: 0, hedged: 0, verify: 0, signedOnly: 0 };
  for (const { file, mode, tests } of groups) {
    counts[mode] += tests.length;
    const requests = tests.map(test => test.request);
    // Wycheproof asks randomized signing interfaces to also reproduce the vectors without rnd, given 32 zero bytes.
    const zeroRandomness = requests.map(request => ({ ...request, rnd: '00'.repeat(32) }));
    for (const [name, run] of Object.entries(backends)) {
      const hedgedSigner = fixedRandomness.has(name);
      if (mode === 'hedged' && !hedgedSigner) continue;
      const batches = [['', requests]];
      if (mode === 'deterministic' && hedgedSigner) batches.push([' with zero randomness', zeroRandomness]);
      for (const [variant, batch] of batches) {
        const answers = run(level, batch);
        tests.forEach(({ tcId, flags, comment, expected, pk }, i) => {
          const label = `${name} ML-DSA-${level} Wycheproof ${file} tcId ${tcId}${variant} (${flags.join(', ')}: ${comment})`;
          // Verification expects a verdict. Signing with an overlong context expects null.
          if (mode === 'verify' || expected === null) return assert.ok(answers[i] === expected, label);
          assert.ok(answers[i]?.sig === expected, `${label} sig`);
          assert.ok(answers[i].pk === pk, `${label} pk`);
        });
      }
    }
  }

  // A valid signing vector is also a verification input. Check each distinct one the verification file lacks.
  const key = ({ pk, sig, message, context }) => [pk, sig, message, context].join(':');
  const seen = new Set(groups.filter(group => group.mode === 'verify').flatMap(group => group.tests.map(test => key(test.request))));
  const signed = [];
  for (const { file, mode, tests } of groups) {
    if (mode === 'verify') continue;
    for (const { tcId, expected, pk, request: { message, context } } of tests) {
      const request = { op: 'verify', pk, sig: expected, message, context };
      if (expected === null || seen.has(key(request))) continue;
      seen.add(key(request));
      signed.push({ file, tcId, request });
    }
  }
  counts.signedOnly = signed.length;
  for (const [name, run] of Object.entries(backends)) {
    const answers = run(level, signed.map(({ request }) => request));
    signed.forEach(({ file, tcId }, i) => {
      assert.ok(answers[i] === true, `${name} ML-DSA-${level} Wycheproof ${file} tcId ${tcId} published signature must verify`);
    });
  }
  assert.deepEqual(counts, wycheproofCounts[level], 'pinned Wycheproof case counts');
  console.log(`ML-DSA-${level} Wycheproof: ${counts.deterministic} deterministic signing and ${counts.verify} verification cases passed across ${Object.keys(backends).length} backends, which also verified ${counts.signedOnly} signatures found only in the signing vectors; ${counts.hedged} hedged and ${counts.deterministic} zero-randomness signing cases passed across ${fixedRandomness.size}`);
}

/** Compare canonical encodings, then feed distinct valid and altered inputs to every verifier. */
function* caseSteps(level, { seed, message, context, rnd, bit }) {
  const sign = { op: 'sign', seed, message, context };
  const hedged = { ...sign, rnd };
  const [reference, nobleHedged] = noble(level, [sign, hedged]);
  for (const [field, length] of Object.entries(sizes[level])) {
    assert.equal(reference[field].length, length * 2, `ML-DSA-${level} ${field} encoded length`);
  }
  for (const [name, run] of Object.entries(backends)) {
    if (name === 'noble') continue;
    const supportsHedged = fixedRandomness.has(name);
    const [result, hedgedResult] = yield { run, requests: supportsHedged ? [sign, hedged] : [sign] };
    if (supportsHedged) {
      assert.ok(nobleHedged.sig === hedgedResult.sig, `ML-DSA-${level} noble vs ${name} hedged signature`);
    }
    for (const field of ['pk', 'sk', 'sig']) {
      assert.ok(reference[field] === result[field], `ML-DSA-${level} noble vs ${name} deterministic ${field}`);
    }
  }

  const { pk, sig } = reference;
  assert.equal(nobleHedged.sig === sig, rnd === '00'.repeat(32), 'zero signing coins reproduce deterministic signing');
  const verify = { op: 'verify', pk, sig, message, context };
  const probes = [
    ['deterministic signature', true, verify],
    ['hedged signature', true, { ...verify, sig: nobleHedged.sig }],
    ['changed message', false, { ...verify, message: message + '00' }],
    ['changed context', false, { ...verify, context: context ? flip(context, bit) : '00' }],
    ['changed key', false, { ...verify, pk: flip(pk, bit) }],
    ['changed signature', false, { ...verify, sig: flip(sig, bit) }],
    ['short key', false, { ...verify, pk: pk.slice(2) }],
    ['long key', false, { ...verify, pk: pk + '00' }],
    ['short signature', false, { ...verify, sig: sig.slice(2) }],
    ['long signature', false, { ...verify, sig: sig + '00' }],
  ];
  for (const [name, run] of Object.entries(backends)) {
    const results = yield { run, requests: probes.map(([, , request]) => request) };
    probes.forEach(([label, expected], index) => {
      assert.equal(results[index], expected, `ML-DSA-${level} ${name} ${label}`);
    });
  }
}

/** Run the same assertions for one case or a batch, preserving each adapter's answer order. */
function checkCases(level, inputs) {
  const tasks = inputs.map(input => caseSteps(level, input));
  const steps = tasks.map(task => task.next());
  while (!steps[0].done) {
    const { run } = steps[0].value;
    assert.ok(steps.every(step => !step.done && step.value.run === run));
    const answers = run(level, steps.flatMap(step => step.value.requests));
    let offset = 0;
    for (const [i, step] of steps.entries()) {
      const end = offset + step.value.requests.length;
      steps[i] = tasks[i].next(answers.slice(offset, end));
      offset = end;
    }
    assert.equal(offset, answers.length);
  }
  assert.ok(steps.every(step => step.done));
}

const runs = Number(values.runs);
assert.ok(Number.isSafeInteger(runs) && runs > 0, '--runs must be a positive integer');
const randomSeed = values.seed === undefined ? randomBytes(4).readInt32LE() : Number(values.seed);
assert.ok((randomSeed | 0) === randomSeed, '--seed must be a signed 32-bit integer');
const levels = values.level ? [values.level] : Object.keys(schemes);
if (values.path !== undefined) assert.ok(values.level && values.seed, '--path requires --seed and --level');
for (const level of levels) {
  assert.ok(Object.hasOwn(schemes, level), 'expected --level 44, 65 or 87');
  console.log(`ML-DSA-${level}: seed ${randomSeed}, ${runs} generated cases`);
  knownAnswers(level);
  acvpAnswers(level);
  wycheproofAnswers(level);
  if (values.case) {
    checkCases(level, [JSON.parse(values.case)]);
    console.log(`ML-DSA-${level}: replay passed`);
    continue;
  }
  checkCases(level, [
    { seed: '00'.repeat(32), message: '', context: '', rnd: '00'.repeat(32), bit: 0 },
    { seed: 'ff'.repeat(32), message: '80'.repeat(136), context: 'ff'.repeat(255), rnd: '80'.repeat(32), bit: 31 },
  ]);
  let batchFailure;
  if (values.batch && values.path === undefined) {
    const cases = generatedCases(level, runs, randomSeed);
    const hash = createHash('sha256');
    try {
      for (let offset = 0; offset < cases.length; offset += 64) {
        const batch = cases.slice(offset, offset + 64);
        checkCases(level, batch);
        for (const input of batch) hash.update(JSON.stringify(input) + '\n');
      }
    } catch (error) {
      batchFailure = error;
      console.error(`Batch failed at ML-DSA-${level}, seed ${randomSeed}. Replaying individual cases for shrinking.`, error);
    }
    if (!batchFailure) {
      console.log(JSON.stringify({ level, seed: randomSeed, passed: runs, backends: Object.keys(backends), inputSHA256: hash.digest('hex') }));
      continue;
    }
  }
  const result = fc.check(fc.property(caseInputs(level), input => checkCases(level, [input])), {
    numRuns: runs, seed: randomSeed, path: values.path,
  });
  if (result.failed) {
    console.error(`ML-DSA-${level} failed after ${result.numShrinks} shrinks: ${result.errorInstance}`);
    const candidateArg = values.candidate ? ` --candidate '${values.candidate.replaceAll("'", `'"'"'`)}'` : '';
    const skipArg = skipped.map(name => ` --skip ${name}`).join('');
    const command = `npm test -- --level ${level}${candidateArg}${skipArg}`;
    console.error(`Replay: ${command} --case '${JSON.stringify(result.counterexample[0])}'`);
    console.error(`fast-check: ${command} --runs ${runs} --seed=${result.seed} --path '${result.counterexamplePath}'`);
    process.exitCode = 1;
    break;
  }
  if (batchFailure) throw batchFailure;
  console.log(`ML-DSA-${level}: known answers, boundaries and ${result.numRuns} generated cases passed across ${Object.keys(backends).length} backends (seed ${result.seed})`);
}
