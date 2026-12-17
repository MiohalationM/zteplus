// Chart Y-axis scaling. Kept dependency-free so it can be unit-tested with
// plain `node --test` against the TypeScript source.

// Idle traffic must not look like a spike. A 2 Mbps floor keeps 100–200 Kbps
// ripples inside the bottom 10% of the plot instead of pinning them to the top.
export const MIN_SCALE_BPS = 2_000_000

// Candidate steps, in the same order the axis reads them. Every step is a
// multiple of 4 so the four interior grid ticks (scale/4, 2/4, 3/4, 4/4) stay
// whole: 2M → 0.5/1/1.5/2 Mbps, 10M → 2.5/5/7.5/10 Mbps, and so on.
const BASES = [1, 2, 4, 8, 10]
const MAX_EXP = 15

function candidates(): number[] {
  const seen = new Set<number>()
  const out: number[] = []
  for (let exp = 6; exp <= MAX_EXP; exp++) {
    const power = 10 ** exp
    for (const base of BASES) {
      const value = base * power
      if (value < MIN_SCALE_BPS || seen.has(value)) continue
      seen.add(value)
      out.push(value)
    }
  }
  return out.sort((a, b) => a - b)
}

const STEPS = candidates()

/**
 * Pick the chart ceiling for a peak rate in bits per second.
 *
 * Applies 15% headroom above the observed peak, never drops below the idle
 * floor, and rounds up to the smallest clean step (2M, 4M, 8M, 10M, 20M, …).
 */
export function chartScale(peakBps: number): number {
  const peak = Number.isFinite(peakBps) && peakBps > 0 ? peakBps : 0
  const target = Math.max(MIN_SCALE_BPS, peak * 1.15)
  for (const step of STEPS) {
    if (step >= target) return step
  }
  return STEPS[STEPS.length - 1]
}
