// SPDX-License-Identifier: GPL-3.0-or-later
// Regenerate each completed shard, verify its input digest and count distinct signing inputs.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { generatedCases, sizes } from '../inputs.mjs';

const ledger = process.argv[2];
if (!ledger) {
  console.error('Usage: npm run audit -- <path/to/completed.jsonl>');
  process.exit(1);
}
const rows = readFileSync(ledger, 'utf8').trim().split('\n').map(line => JSON.parse(line));
const allTriples = new Set();
const stats = {};
const fingerprint = value => createHash('sha256').update(value).digest('hex');
let matchedBatchHashes = 0;
for (const level of Object.keys(sizes)) {
  const shards = new Set(), triples = new Set(), seeds = new Set(), messages = new Set(), contexts = new Set();
  for (const row of rows.filter(row => row.level === level)) {
    assert.ok(!shards.has(row.seed), `Duplicate shard ${level}/${row.seed}`);
    shards.add(row.seed);
    const hash = createHash('sha256');
    for (const input of generatedCases(level, row.passed, row.seed)) {
      hash.update(JSON.stringify(input) + '\n');
      const triple = fingerprint(JSON.stringify([input.seed, input.message, input.context]));
      triples.add(triple);
      allTriples.add(triple);
      seeds.add(input.seed);
      messages.add(fingerprint(input.message));
      contexts.add(fingerprint(input.context));
    }
    assert.equal(hash.digest('hex'), row.inputSHA256, `ML-DSA-${level} seed ${row.seed}`);
    matchedBatchHashes++;
  }
  stats[level] = { uniqueKeySeeds: seeds.size, uniqueMessages: messages.size, uniqueContexts: contexts.size,
    uniqueDeterministicSigningInputs: triples.size };
}
assert.equal(matchedBatchHashes, rows.length);
console.log(JSON.stringify({ matchedBatchHashes, distinctInputsIgnoringParameterSet: allTriples.size, stats }, null, 2));
