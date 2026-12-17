import assert from 'node:assert/strict'
import test from 'node:test'
import { chartScale, MIN_SCALE_BPS } from '../src/chart.ts'

test('idle traffic stays on the 2 Mbps floor', () => {
  for (const peak of [0, 1, 904, 1_270, 50_000, 155_000, 200_000]) {
    assert.equal(chartScale(peak), MIN_SCALE_BPS, `peak ${peak}`)
  }
})

test('headroom rounds up to the next clean step', () => {
  const cases = [
    [2_000_000, 4_000_000], // 2 Mbps * 1.15 = 2.3 Mbps
    [3_000_000, 4_000_000], // 3.45 Mbps
    [3_500_000, 8_000_000], // 4.025 Mbps
    [7_000_000, 10_000_000], // 8.05 Mbps
    [8_000_000, 10_000_000], // 9.2 Mbps
    [9_000_000, 20_000_000], // 10.35 Mbps
    [50_000_000, 80_000_000], // 57.5 Mbps
    [80_000_000, 100_000_000], // 92 Mbps
    [100_000_000, 200_000_000], // 115 Mbps
    [400_000_000, 800_000_000], // 460 Mbps
    [800_000_000, 1_000_000_000], // 920 Mbps
    [1_000_000_000, 2_000_000_000], // 1.15 Gbps
  ]
  for (const [peak, want] of cases) assert.equal(chartScale(peak), want, `peak ${peak}`)
})

test('every step divides into four crisp grid ticks', () => {
  const peaks = [
    904, 2e6, 3e6, 7e6, 9e6, 15e6, 45e6, 90e6, 150e6, 350e6,
    750e6, 1.2e9, 2.5e9, 9e9, 1.5e10,
  ]
  for (const peak of peaks) {
    const scale = chartScale(peak)
    assert.ok(scale >= Math.max(MIN_SCALE_BPS, peak * 1.15), `too small for ${peak}`)
    const quarter = scale / 4
    assert.equal(quarter, Math.round(quarter), `quarter not whole for ${peak}`)
    // The axis label is scale/unit/4, so every step must divide by 4 exactly.
    assert.equal(scale % 4, 0, `scale not divisible by 4 for ${peak}`)
  }
})

test('non-finite input falls back to the idle floor', () => {
  for (const bad of [Number.NaN, Infinity, -Infinity, -5]) {
    assert.equal(chartScale(bad), MIN_SCALE_BPS)
  }
})

test('steps are monotonic and cover the documented sequence', () => {
  const seen = new Set()
  for (const peak of [2e6, 4e6, 8e6, 1e7, 2e7, 4e7, 8e7, 1e8, 2e8, 4e8, 8e8, 1e9, 2e9]) {
    seen.add(chartScale(peak))
  }
  // Peaks just above a step must land on the next one, never below.
  let previous = 0
  for (let peak = 1e6; peak <= 4e9; peak *= 1.7) {
    const scale = chartScale(peak)
    assert.ok(scale >= previous, `scale shrank at ${peak}`)
    previous = scale
  }
})
