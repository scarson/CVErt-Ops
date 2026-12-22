// ABOUTME: Loads every watchlist of an organization, for choosing among them and for their names.
// ABOUTME: The API lists them in pages of at most 20.

import type { ApiResult } from '@/composables/useOrgResource'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'

type WatchlistEntry = components['schemas']['WatchlistEntry']

const PAGE_SIZE = 20
const MAX_PAGES = 50

/**
 * Resolves to the watchlists of all pages, or to the first page request that failed. With
 * `wanted`, it asks for no more pages once it has the watchlists with these IDs.
 */
export async function loadWatchlists(
  orgId: string,
  signal: AbortSignal,
  wanted?: readonly string[],
): Promise<ApiResult<WatchlistEntry[]>> {
  const missing = wanted && new Set(wanted)
  const watchlists: WatchlistEntry[] = []
  let cursor: string | undefined
  for (let page = 1; ; page++) {
    const result = await client.GET('/orgs/{org_id}/watchlists', {
      params: { path: { org_id: orgId }, query: { limit: PAGE_SIZE, cursor } },
      signal,
    })
    if (!result.data) return result
    watchlists.push(...result.data.items)
    for (const { id } of result.data.items) missing?.delete(id)
    cursor = result.data.next_cursor
    if (!cursor || missing?.size === 0 || page === MAX_PAGES) return { data: watchlists, response: result.response }
  }
}

/** Whether two selections hold the same watchlists, in any order. */
export function sameWatchlists(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((id) => b.includes(id))
}

/** Names a watchlist that a record still holds and the organization no longer has. */
export function deletedWatchlistName(id: string): string {
  return `Deleted watchlist (${id.slice(0, 8)})`
}
