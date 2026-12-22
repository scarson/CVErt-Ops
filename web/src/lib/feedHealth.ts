// ABOUTME: Names the state of a vulnerability feed from its sync record.
// ABOUTME: Shared by the feed status page and the admin dashboard, so both count and label feeds alike.

export type FeedHealth = 'Healthy' | 'Failing' | 'Never Synced' | 'Paused'

interface FeedSyncRecord {
  last_success_at?: string
  consecutive_failures: number
  paused_at?: string | null
}

/** A paused feed is Paused whatever its last runs did, because it does not run. */
export function feedHealth(feed: FeedSyncRecord): FeedHealth {
  if (feed.paused_at) return 'Paused'
  if (feed.consecutive_failures > 0) return 'Failing'
  if (feed.last_success_at) return 'Healthy'
  return 'Never Synced'
}
