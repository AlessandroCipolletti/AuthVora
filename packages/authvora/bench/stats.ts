export interface BenchSummary {
  count: number
  p50: number
  p95: number
  p99: number
  opsPerSec: number
}

/** Nearest-rank percentile. `sorted` must be ascending and non-empty. */
export function percentile(sorted: readonly number[], ratio: number): number {
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(ratio * sorted.length) - 1))
  return sorted[index] ?? Number.NaN
}

export function summarize(samplesMs: readonly number[]): BenchSummary {
  if (samplesMs.length === 0 || samplesMs.some((sample) => !Number.isFinite(sample) || sample < 0)) {
    throw new Error('benchmark samples must be finite and non-negative')
  }
  const sorted = [...samplesMs].sort((left, right) => left - right)
  const total = sorted.reduce((sum, sample) => sum + sample, 0)
  return {
    count: sorted.length,
    p50: percentile(sorted, 0.5),
    p95: percentile(sorted, 0.95),
    p99: percentile(sorted, 0.99),
    opsPerSec: total > 0 ? (sorted.length / total) * 1000 : Number.POSITIVE_INFINITY,
  }
}
