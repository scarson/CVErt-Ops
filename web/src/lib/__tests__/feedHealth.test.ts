// ABOUTME: Tests for naming a feed's state from its sync record.
// ABOUTME: Covers the order of precedence when more than one state applies.

import { describe, expect, it } from 'vitest'
import { feedHealth } from '../feedHealth'

const AT = '2026-01-01T00:00:00Z'

describe('feedHealth', () => {
  it.each([
    ['Healthy', { consecutive_failures: 0, last_success_at: AT }],
    ['Healthy', { consecutive_failures: 0, last_success_at: AT, paused_at: null }],
    ['Never Synced', { consecutive_failures: 0 }],
    ['Failing', { consecutive_failures: 1, last_success_at: AT }],
    ['Failing', { consecutive_failures: 1 }],
    ['Paused', { consecutive_failures: 1, last_success_at: AT, paused_at: AT }],
    ['Paused', { consecutive_failures: 0, paused_at: AT }],
  ])('is %s for %o', (health, feed) => {
    expect(feedHealth(feed)).toBe(health)
  })
})
