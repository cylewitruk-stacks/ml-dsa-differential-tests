// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Seeded input generation shared by the test runner and the campaign audit.
import assert from 'node:assert/strict';
import fc from 'fast-check';

// FIPS 204 Table 2, lengths in octets.
export const sizes = {
  44: { pk: 1312, sk: 2560, sig: 2420 },
  65: { pk: 1952, sk: 4032, sig: 3309 },
  87: { pk: 2592, sk: 4896, sig: 4627 },
};

/** Encode raw bytes for the adapter protocol. */
export const hex = bytes => Buffer.from(bytes).toString('hex');

/** Sample binary fields with shrinkable byte contents, including SHAKE256 rate boundaries. */
function binary(max, boundaries) {
  return fc.oneof(
    fc.uint8Array({ maxLength: max }),
    fc.constantFrom(...boundaries).chain(length => fc.uint8Array({ minLength: length, maxLength: length })),
  ).map(hex);
}

/** Property inputs for one FIPS 204 parameter set. */
export function caseInputs(level) {
  const bytes32 = fc.uint8Array({ minLength: 32, maxLength: 32 }).map(hex);
  return fc.record({
    seed: bytes32, rnd: bytes32,
    message: binary(4096, [0, 1, 135, 136, 137, 4096]),
    context: binary(255, [0, 1, 254, 255]),
    bit: fc.integer({ min: 0, max: sizes[level].sig * 8 - 1 }),
  });
}

/** Regenerate the exact fast-check input stream for one campaign shard. */
export function generatedCases(level, runs, seed) {
  const cases = [];
  fc.assert(fc.property(caseInputs(level), input => { cases.push(input); }), { numRuns: runs, seed });
  assert.equal(cases.length, runs);
  return cases;
}
