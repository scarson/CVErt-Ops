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
    email_verified: true,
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

/** The answer to an invitation's create or resend; an email_error says that no email went out. */
export function makeMailedInvitation(
  overrides: Partial<Schemas['MailedInvitation']> = {},
): Schemas['MailedInvitation'] {
  return { ...makeInvitation(), ...overrides }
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

export function makeAlertRule(
  overrides: Partial<Schemas['AlertRuleEntry']> = {},
): Schemas['AlertRuleEntry'] {
  return {
    id: 'rule-001',
    name: 'Critical CVEs',
    logic: 'and',
    conditions: [{ field: 'severity', operator: 'eq', value: 'critical' }],
    watchlist_ids: [],
    has_epss_condition: false,
    is_epss_only: false,
    status: 'active',
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeAlertEvent(
  overrides: Partial<Schemas['AlertEventEntry']> = {},
): Schemas['AlertEventEntry'] {
  return {
    id: 'event-001',
    rule_id: 'rule-001',
    cve_id: 'CVE-2024-12345',
    material_hash: 'b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c',
    last_match_state: true,
    suppress_delivery: false,
    first_fired_at: '2025-01-10T08:00:00Z',
    last_fired_at: '2025-01-10T08:00:00Z',
    times_fired: 1,
    ...overrides,
  }
}

/** A webhook channel, its secrets masked as the server masks them. */
export function makeChannel(
  overrides: Partial<Schemas['ChannelEntry']> = {},
): Schemas['ChannelEntry'] {
  return {
    id: 'channel-001',
    org_id: 'org-1',
    name: 'Ops Webhook',
    type: 'webhook',
    config: {
      url: 'https://hooks.example.com/***',
      format: 'json',
      custom_headers: { 'X-Api-Key': '[REDACTED]' },
    },
    has_secondary_secret: false,
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeEmailChannel(
  overrides: Partial<Schemas['ChannelEntry']> = {},
): Schemas['ChannelEntry'] {
  return makeChannel({
    id: 'channel-002',
    name: 'Security Team',
    type: 'email',
    config: { recipients: ['security@example.com'] },
    ...overrides,
  })
}

export function makeDelivery(
  overrides: Partial<Schemas['DeliveryEntry']> = {},
): Schemas['DeliveryEntry'] {
  return {
    id: 'delivery-001',
    org_id: 'org-1',
    rule_id: 'rule-001',
    channel_id: 'channel-001',
    kind: 'alert',
    status: 'succeeded',
    attempt_count: 1,
    send_after: '2025-01-10T08:00:00Z',
    last_attempted_at: '2025-01-10T08:00:05Z',
    delivered_at: '2025-01-10T08:00:05Z',
    created_at: '2025-01-10T08:00:00Z',
    updated_at: '2025-01-10T08:00:05Z',
    ...overrides,
  }
}

export function makeReport(
  overrides: Partial<Schemas['ReportEntry']> = {},
): Schemas['ReportEntry'] {
  return {
    id: 'report-001',
    org_id: 'org-1',
    name: 'Daily Digest',
    scheduled_time: '09:00:00',
    timezone: 'UTC',
    frequency: 'daily',
    next_run_at: '2025-01-16T09:00:00Z',
    watchlist_ids: [],
    send_on_empty: false,
    ai_summary: false,
    status: 'active',
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeSavedSearch(
  overrides: Partial<Schemas['SavedSearchEntry']> = {},
): Schemas['SavedSearchEntry'] {
  return {
    id: 'search-001',
    name: 'KEV this quarter',
    query_json: {
      logic: 'and',
      conditions: [{ field: 'in_cisa_kev', operator: 'eq', value: true }],
    },
    is_shared: false,
    is_creator: true,
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeSSODomain(overrides: Partial<Schemas['SsoDomain']> = {}): Schemas['SsoDomain'] {
  return { domain: 'example.com', status: 'verified', ...overrides }
}

export function makeSSO(overrides: Partial<Schemas['SsoResponse']> = {}): Schemas['SsoResponse'] {
  return {
    id: 'sso-001',
    org_id: 'org-1',
    display_name: 'Acme SSO',
    issuer_url: 'https://idp.example.com',
    client_id: 'cvert-ops',
    client_secret: '***',
    scopes: ['openid', 'profile', 'email'],
    enabled: true,
    domains: [makeSSODomain()],
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeSCIMConfig(
  overrides: Partial<Schemas['ScimConfigResponse']> = {},
): Schemas['ScimConfigResponse'] {
  return {
    id: 'scim-001',
    org_id: 'org-1',
    enabled: true,
    default_role: 'viewer',
    token_prefix: 'SCIMPREFIX',
    created_at: '2025-01-01T00:00:00Z',
    updated_at: '2025-01-15T10:30:00Z',
    ...overrides,
  }
}

export function makeSCIMGroup(
  overrides: Partial<Schemas['ScimGroupItem']> = {},
): Schemas['ScimGroupItem'] {
  return {
    id: 'scim-group-001',
    external_id: 'idp-group-001',
    display_name: 'Platform Engineering',
    mapped_role: null,
    mapped_group_id: null,
    member_count: 4,
    created_at: '2025-01-01T00:00:00Z',
    ...overrides,
  }
}

export function makeDryRun(
  overrides: Partial<Schemas['DryRunResponse']> = {},
): Schemas['DryRunResponse'] {
  return {
    match_count: 2,
    candidates_evaluated: 120,
    partial: false,
    sample_cves: ['CVE-2024-12345', 'CVE-2024-23456'],
    ...overrides,
  }
}

// A client result for a successful request.
export function ok(data: unknown) {
  return {
    data,
    error: undefined,
    response: { status: 200, ok: true, headers: new Headers() } as Response,
  } as any
}

// A client result carrying an RFC 9457 problem, with the errors[] of a 422 and the
// response headers a spec needs, such as Retry-After.
export function problem(
  status: number,
  type: string | undefined,
  detail: string,
  { errors, headers }: { errors?: Schemas['ErrorDetail'][]; headers?: Record<string, string> } = {},
) {
  return {
    data: undefined,
    error: { type: type ?? 'about:blank', status, detail, ...(errors && { errors }) },
    response: { status, ok: false, headers: new Headers(headers) } as Response,
  } as any
}
