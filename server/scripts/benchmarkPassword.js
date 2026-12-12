import { performance } from 'node:perf_hooks';

import {
  hashPassword,
  verifyPassword,
  PASSWORD_HASH_POLICY,
} from '../src/security/passwordService.js';

const BENCHMARK_PASSWORD = 'parallax-benchmark-test-password';

const SAMPLE_COUNT = 3;

const results = [];

console.log('Argon2id password benchmark');

console.log(PASSWORD_HASH_POLICY);

for (let sample = 1; sample <= SAMPLE_COUNT; sample += 1) {
  const hashStarted = performance.now();

  const hash = await hashPassword(BENCHMARK_PASSWORD);

  const hashDuration = performance.now() - hashStarted;

  const verifyStarted = performance.now();

  const verified = await verifyPassword(
    hash,

    BENCHMARK_PASSWORD,
  );

  const verifyDuration = performance.now() - verifyStarted;

  if (!verified) {
    throw new Error('Benchmark password verification failed.');
  }

  results.push({
    sample,

    hashMs: Number(hashDuration.toFixed(2)),

    verifyMs: Number(verifyDuration.toFixed(2)),
  });
}

const averageHash =
  results.reduce(
    (sum, result) => sum + result.hashMs,

    0,
  ) / SAMPLE_COUNT;

const averageVerify =
  results.reduce(
    (sum, result) => sum + result.verifyMs,

    0,
  ) / SAMPLE_COUNT;

console.table(results);

console.log(`Average hashing time: ${averageHash.toFixed(2)} ms`);

console.log(`Average verification time: ${averageVerify.toFixed(2)} ms`);
