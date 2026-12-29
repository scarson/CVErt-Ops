// ABOUTME: Loads the watchlists of an organization, for choosing among them and for their names, and names their items.
// ABOUTME: The API lists them in pages of at most 20, and a load stops at a number of pages.

import type { ApiResult } from '@/composables/useOrgResource'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'

type WatchlistEntry = components['schemas']['WatchlistEntry']

const PAGE_SIZE = 20
const MAX_PAGES = 50

/** The most watchlists that are loaded: the newest ones. */
export const MAX_WATCHLISTS = PAGE_SIZE * MAX_PAGES

export interface LoadedWatchlists {
  watchlists: WatchlistEntry[]
  /** Whether these are all there are, so that one that is not among them was deleted. */
  complete: boolean
}

/**
 * Resolves to the watchlists of up to MAX_PAGES pages, or to the first page request that failed.
 * With `wanted`, it asks for no more pages once it has the watchlists with these IDs.
 */
export async function loadWatchlists(
  orgId: string,
  signal: AbortSignal,
  wanted?: readonly string[],
): Promise<ApiResult<LoadedWatchlists>> {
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
    if (!cursor || missing?.size === 0 || page === MAX_PAGES) {
      return { data: { watchlists, complete: !cursor }, response: result.response }
    }
  }
}

/** Names a watchlist item by what it matches. */
export function itemLabel(item: {
  item_type: 'package' | 'cpe' | 'cve'
  ecosystem?: string
  package_name?: string
  version?: string
  cpe?: string
  cve_id?: string
}): string {
  if (item.item_type === 'package') {
    return `${item.ecosystem}/${item.package_name}${item.version ? ` ${item.version}` : ''}`
  }
  return (item.item_type === 'cve' ? item.cve_id : item.cpe) ?? ''
}

/** Whether two selections hold the same watchlists, in any order. */
export function sameWatchlists(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((id) => b.includes(id))
}

/** Names a watchlist that a record holds and that is not among the loaded ones, which may be `complete`. */
export function unlistedWatchlistName(id: string, complete: boolean): string {
  const shortId = id.slice(0, 8)
  return complete ? `Deleted watchlist (${shortId})` : `Watchlist (${shortId}), name not loaded`
}
