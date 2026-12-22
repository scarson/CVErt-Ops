// ABOUTME: Turns a notification channel's config into the fields of its form, and back into a request.
// ABOUTME: Follows the server's rules for masked values: they stand for the stored ones while the scheme and host stay the same.

import { problemDetail, splitFieldErrors } from '@/lib/api/problems'

export interface HeaderDraft {
  /** Tells rows apart in a list, where names can repeat or be empty. */
  key: number
  name: string
  value: string
  /** The value as the server masks it, while the stored one is kept. Null for a typed value. */
  masked: string | null
}

export interface WebhookDraft {
  /** The channel's URL as the server masks it, or empty for a channel not created yet. */
  storedUrl: string
  /** The typed URL. Null keeps the stored one. */
  url: string | null
  /** Empty to let the server detect the format from the URL. */
  format: string
  headers: HeaderDraft[]
}

export interface EmailDraft {
  /** One recipient per line. */
  recipients: string
}

export interface WebhookConfig {
  url: string
  format?: string
  custom_headers?: Record<string, string>
}

export type ChannelField = 'name' | 'type' | 'url' | 'format' | 'headers' | 'recipients'
export type ChannelFieldErrors = Partial<Record<ChannelField, string>>

const MAX_RECIPIENTS = 50

let headerKey = 0

export function newHeader(): HeaderDraft {
  return { key: ++headerKey, name: '', value: '', masked: null }
}

function members(config: unknown): Record<string, unknown> {
  return typeof config === 'object' && config !== null ? (config as Record<string, unknown>) : {}
}

export function webhookDraft(config: unknown): WebhookDraft {
  const { url, format, custom_headers } = members(config)
  const storedUrl = typeof url === 'string' ? url : ''
  return {
    storedUrl,
    url: storedUrl === '' ? '' : null,
    format: typeof format === 'string' ? format : '',
    headers: Object.entries(members(custom_headers)).flatMap(([name, value]) =>
      typeof value === 'string' ? [{ ...newHeader(), name, masked: value }] : [],
    ),
  }
}

// The scheme and host of a URL as notify.RedactURL reads them: the scheme without letter
// case, the host and port as written. URL() lower-cases the host and drops a default port.
function destination(url: string): { scheme: string; host: string } | null {
  const match = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i.exec(url)
  if (!match) return null
  const host = match[2]!.slice(match[2]!.lastIndexOf('@') + 1)
  return host === '' ? null : { scheme: match[1]!.toLowerCase(), host }
}

/** Whether the server takes two URLs for the same destination, so that masked values may stay. */
export function sameDestination(a: string, b: string): boolean {
  const [first, second] = [destination(a), destination(b)]
  return first !== null && second !== null && first.scheme === second.scheme && first.host === second.host
}

/**
 * Whether Power Automate serves the URL, as the server reads the host (isPowerAutomateHost).
 * A Teams workflow and a flow that reads the JSON body both have such a URL, so the format
 * cannot be detected from it.
 */
export function isPowerAutomateUrl(url: string): boolean {
  const host = destination(url)?.host ?? ''
  return /\.(logic\.azure|api\.powerplatform)\.com\.?(:\d*)?$/i.test(host)
}

/** The URL the channel would have: the typed one, or the stored one as the server masks it. */
export function effectiveUrl(draft: WebhookDraft): string {
  return draft.url === null ? draft.storedUrl : draft.url.trim()
}

/** Whether the typed URL leaves the stored scheme and host, so that each secret is needed again. */
export function addressChanges(draft: WebhookDraft): boolean {
  if (draft.storedUrl === '' || draft.url === null || draft.url.trim() === '') return false
  return !sameDestination(draft.url.trim(), draft.storedUrl)
}

/** Whether the header's stored value stays, so that there is none to type. */
export function keepsValue(draft: WebhookDraft, header: HeaderDraft): boolean {
  return header.masked !== null && !addressChanges(draft)
}

function filledHeaders(draft: WebhookDraft): HeaderDraft[] {
  return draft.headers.filter((h) => h.masked !== null || h.name.trim() !== '' || h.value !== '')
}

export function webhookConfig(draft: WebhookDraft): WebhookConfig {
  const headers = filledHeaders(draft).map((h) => [
    h.name.trim(),
    keepsValue(draft, h) ? h.masked! : h.value,
  ])
  return {
    url: effectiveUrl(draft),
    ...(draft.format !== '' && { format: draft.format }),
    ...(headers.length > 0 && { custom_headers: Object.fromEntries(headers) }),
  }
}

function urlError(draft: WebhookDraft): string | undefined {
  if (draft.url === null) return undefined
  const url = draft.url.trim()
  if (url === '') return 'Enter the URL.'
  if (url.endsWith('/***')) return 'This address is masked. Enter the whole URL.'
  const scheme = destination(url)?.scheme
  if (scheme !== 'https' && scheme !== 'http') return 'Enter a whole URL, starting with https://.'
  return undefined
}

function formatError(draft: WebhookDraft): string | undefined {
  if (draft.format !== '' || !isPowerAutomateUrl(effectiveUrl(draft))) return undefined
  return 'Choose a format: Microsoft Teams for a Teams workflow, or JSON for a flow of your own that reads it.'
}

// A repeated name would drop one of the two values from the request without a word.
function headersError(draft: WebhookDraft): string | undefined {
  const headers = filledHeaders(draft)
  if (headers.some((h) => h.name.trim() === '' || (!keepsValue(draft, h) && h.value === ''))) {
    return 'Every header needs a name and a value.'
  }
  const seen = new Set<string>()
  for (const { name } of headers) {
    const folded = name.trim().toLowerCase()
    if (seen.has(folded)) return `Two headers are named ${name.trim()}.`
    seen.add(folded)
  }
  return undefined
}

function withoutUndefined(errors: ChannelFieldErrors): ChannelFieldErrors {
  return Object.fromEntries(Object.entries(errors).filter(([, message]) => message !== undefined))
}

/** What must be corrected before the config can be sent. The server checks everything else. */
export function webhookErrors(draft: WebhookDraft): ChannelFieldErrors {
  return withoutUndefined({
    url: urlError(draft),
    format: formatError(draft),
    headers: headersError(draft),
  })
}

export function emailDraft(config: unknown): EmailDraft {
  const { recipients } = members(config)
  if (!Array.isArray(recipients)) return { recipients: '' }
  return { recipients: recipients.filter((r) => typeof r === 'string').join('\n') }
}

export function emailConfig(draft: EmailDraft): { recipients: string[] } {
  const lines = draft.recipients.split('\n').map((line) => line.trim())
  return { recipients: lines.filter((line) => line !== '') }
}

export function emailErrors(draft: EmailDraft): ChannelFieldErrors {
  const { length } = emailConfig(draft).recipients
  if (length === 0) return { recipients: 'Enter at least one recipient.' }
  if (length > MAX_RECIPIENTS) return { recipients: `Enter at most ${MAX_RECIPIENTS} recipients.` }
  return {}
}

const LOCATIONS: Record<string, ChannelField> = {
  'body.name': 'name',
  'body.type': 'type',
  'body.config.url': 'url',
  'body.config.format': 'format',
  'body.config.custom_headers': 'headers',
  'body.config.recipients': 'recipients',
}

/** Sorts the messages of a failed create or change by form field; `rest` has those about none. */
export function channelErrors(
  { error, response }: { error?: unknown; response: Response },
  fallback: string,
): { fields: ChannelFieldErrors; rest: string[] } {
  // The one conflict of both requests is a name in use.
  if (response.status === 409) return { fields: { name: problemDetail(error, fallback) }, rest: [] }
  return splitFieldErrors(error, LOCATIONS, fallback)
}
