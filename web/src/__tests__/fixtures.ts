// ABOUTME: Typed builders for the API shapes the specs fake, checked against the OpenAPI schema.
// ABOUTME: A spec passes the values its assertions depend on and the builder fills in the rest.

import type { components } from '@/lib/api/schema'

type Schemas = components['schemas']

export function makeOrg(overrides: Partial<Schemas['OrgEntry']> = {}): Schemas['OrgEntry'] {
  return { org_id: 'org-1', name: 'My Org', role: 'admin', suspended: false, ...overrides }
}

export function makeUser(
  overrides: Partial<Schemas['MeOutputBody']> = {},
): Schemas['MeOutputBody'] {
  return {
    user_id: 'u1',
    email: 'test@example.com',
    display_name: 'Test',
    is_site_admin: false,
    force_password_reset: false,
    has_password: true,
    orgs: [],
    ...overrides,
  }
}

export function makeCVEItem(overrides: Partial<Schemas['CVEItem']> = {}): Schemas['CVEItem'] {
  return {
    cve_id: 'CVE-2024-12345',
    description_primary: 'Test vulnerability description',
    cvss_v3_score: 9.8,
    epss_score: 0.975,
    severity: 'critical',
    date_modified: '2024-12-15T10:30:00Z',
    date_published: '2024-12-01T00:00:00Z',
    date_first_seen: '2024-12-01T00:00:00Z',
    cwe_ids: ['CWE-502'],
    exploit_available: false,
    in_cisa_kev: false,
    kev_ransomware_use: false,
    cvss_score_diverges: false,
    ...overrides,
  }
}

export function makeMember(
  overrides: Partial<Schemas['MemberEntry']> = {},
): Schemas['MemberEntry'] {
  return {
    user_id: 'user-001',
    email: 'alice@example.com',
    display_name: 'Alice Smith',
    role: 'member',
    joined_at: '2025-01-01T00:00:00Z',
    active: true,
    scim_exempt: false,
    ...overrides,
  }
}

export function makeInvitation(
  overrides: Partial<Schemas['InvitationEntry']> = {},
): Schemas['InvitationEntry'] {
  return {
    id: 'inv-001',
    email: 'pending@example.com',
    role: 'member',
    expires_at: '2025-01-08T00:00:00Z',
    created_at: '2025-01-01T00:00:00Z',
    ...overrides,
  }
}

export function makeGroup(
  overrides: Partial<Schemas['GroupEntry']> = {},
): Schemas['GroupEntry'] {
  return {
    id: 'grp-001',
    name: 'Engineering',
    description: 'Dev team',
    created_at: '2025-01-01T00:00:00Z',
    ...overrides,
  }
}

export function makeWatchlist(
  overrides: Partial<Schemas['WatchlistEntry']> = {},
): Schemas['WatchlistEntry'] {
  return {
    id: 'wl-001',
    name: 'Production Dependencies',
    description: 'Tracks production packages',
    item_count: 12,
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeWatchlistItem(
  overrides: Partial<Schemas['WatchlistItemEntry']> = {},
): Schemas['WatchlistItemEntry'] {
  return {
    id: 'item-001',
    item_type: 'package',
    ecosystem: 'npm',
    package_name: 'lodash',
    created_at: '2025-01-10T00:00:00Z',
    ...overrides,
  }
}

// A client result for a successful request.
export function ok(data: unknown) {
  return { data, error: undefined, response: { status: 200, ok: true } as Response } as any
}

// A client result carrying an RFC 9457 problem.
export function problem(status: number, type: string | undefined, detail: string) {
  return {
    data: undefined,
    error: { type: type ?? 'about:blank', status, detail },
    response: { status, ok: false } as Response,
  } as any
}
