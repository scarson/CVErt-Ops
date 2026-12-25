// ABOUTME: Tests for lib/textLimits: characters are counted as the server counts them.
// ABOUTME: The numbers are compared with the server's API document.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import * as limits from '../textLimits'

const spec = JSON.parse(readFileSync('../openapi.json', 'utf8'))

function maxLength(schema: string, property: string): number {
  return spec.components.schemas[schema].properties[property].maxLength
}

describe('text limits', () => {
  it.each([
    ['CreateGroupBody', 'description', limits.MAX_DESCRIPTION],
    ['UpdateGroupBody', 'description', limits.MAX_DESCRIPTION],
    ['CreateWatchlistBody', 'description', limits.MAX_DESCRIPTION],
    ['PatchWatchlistBody', 'description', limits.MAX_DESCRIPTION],
    ['CreateWatchlistItemBody', 'package_name', limits.MAX_PACKAGE_NAME],
    ['CreateWatchlistItemBody', 'cpe_normalized', limits.MAX_CPE],
    ['CreateSSOBody', 'issuer_url', limits.MAX_URL],
    ['PatchSSOBody', 'client_id', limits.MAX_CLIENT_ID],
    ['PatchSSOBody', 'client_secret', limits.MAX_CLIENT_SECRET],
  ])('%s.%s is the limit of the server', (schema, property, limit) => {
    expect(limit).toBe(maxLength(schema, property))
  })

  it('has the limit of the CVE search', () => {
    const parameters: { name: string; schema: { maxLength: number } }[] = spec.paths['/cves'].get.parameters
    expect(limits.MAX_SEARCH).toBe(parameters.find(({ name }) => name === 'q')!.schema.maxLength)
  })

  it('counts characters, not code units', () => {
    expect(limits.isTooLong('😀'.repeat(255), 255)).toBe(false)
    expect(limits.isTooLong('😀'.repeat(256), 255)).toBe(true)
    expect(limits.isTooLong('a'.repeat(255), 255)).toBe(false)
  })
})
