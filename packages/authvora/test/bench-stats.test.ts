import assert from 'node:assert/strict'
import test from 'node:test'
import { summarize } from '../bench/stats.ts'

test('summarize reports nearest-rank percentiles and ops/sec', () => {
  assert.deepEqual(summarize([10, 20, 30, 40, 100]), {
    count: 5,
    p50: 30,
    p95: 100,
    p99: 100,
    opsPerSec: 25,
  })
  assert.deepEqual(summarize([8]), {
    count: 1,
    p50: 8,
    p95: 8,
    p99: 8,
    opsPerSec: 125,
  })
})

test('summarize rejects an empty or non-finite sample', () => {
  assert.throws(() => summarize([]), /finite/)
  assert.throws(() => summarize([1, Number.NaN]), /finite/)
  assert.throws(() => summarize([Number.POSITIVE_INFINITY]), /finite/)
  assert.throws(() => summarize([-1]), /finite/)
})
