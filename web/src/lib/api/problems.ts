// ABOUTME: Helpers for reading RFC 9457 problem responses returned by the API client.
// ABOUTME: Lets callers branch on the problem type instead of the status code or detail text.

/** The sign-in session (pending token) is missing, expired, or belongs to another user. */
export const PROBLEM_PENDING_SESSION_INVALID = 'urn:cvert:error:pending-session-invalid'
/** A submitted MFA or enrollment code was wrong. */
export const PROBLEM_INVALID_CODE = 'urn:cvert:error:invalid-code'
/** A submitted current password was wrong. */
export const PROBLEM_INVALID_PASSWORD = 'urn:cvert:error:invalid-password'
/** The TOTP enrollment step expired; setup must run again. */
export const PROBLEM_ENROLLMENT_EXPIRED = 'urn:cvert:error:enrollment-expired'
/** An account without a password signed in too long ago for this change; the user signs in again. */
export const PROBLEM_RECENT_SIGN_IN_REQUIRED = 'urn:cvert:error:recent-sign-in-required'
/** A site admin has suspended the organization the request acts in. */
export const PROBLEM_ORG_SUSPENDED = 'urn:cvert:error:org_suspended'
/** The organization's tier does not include the feature, or its limit is reached. */
export const PROBLEM_TIER_LIMIT = 'urn:cvert:error:tier-limit'
/** Every dry-run slot of the server is in use; Retry-After says when to try again. */
export const PROBLEM_DRY_RUN_BUSY = 'urn:cvert:error:dry_run_busy'
/** A dry run took too long; the same request would again. */
export const PROBLEM_DRY_RUN_TIME_LIMIT = 'urn:cvert:error:dry_run_time_limit'
/** Another alert rule of the organization has the name. */
export const PROBLEM_ALERT_RULE_NAME_TAKEN = 'urn:cvert:error:alert_rule_name_taken'
/** The organization sent too many requests; Retry-After says when to try again. */
export const PROBLEM_RATE_LIMITED = 'urn:cvert:error:rate_limited'
/** The account must change its password before using the app. */
export const PROBLEM_PASSWORD_CHANGE_REQUIRED = 'password_change_required'

/** Returns the problem type, or undefined for untyped (`about:blank`) problems. */
export function problemType(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null) return undefined
  const type = (error as { type?: unknown }).type
  if (typeof type !== 'string' || type === '' || type === 'about:blank') return undefined
  return type
}

/** The whole seconds a refusal asks to wait, or undefined when it names none that makes sense. */
export function retryAfterSeconds(response: Response): number | undefined {
  const value = response.headers.get('Retry-After')
  return value !== null && /^\d{1,9}$/.test(value) ? Number(value) : undefined
}

/** A message of a 422 and the member of the request body it is about. */
export interface FieldError {
  location: string
  message: string
}

// The messages a 422 lists in errors[]. Other statuses can carry decoder diagnostics there,
// which are not for the user, so they have none.
function validationErrors(error: unknown): FieldError[] {
  if (typeof error !== 'object' || error === null) return []
  const { status, errors } = error as { status?: unknown; errors?: unknown }
  if (status !== 422 || !Array.isArray(errors)) return []
  return errors.flatMap((e: unknown) => {
    if (typeof e !== 'object' || e === null) return []
    const { location, message } = e as { location?: unknown; message?: unknown }
    if (typeof message !== 'string' || message === '') return []
    return [{ location: typeof location === 'string' ? location : '', message }]
  })
}

/**
 * Returns the text to show a user for a failed request. A 422 names each
 * problem in errors[], because its detail only says that validation failed.
 * Other statuses can carry decoder diagnostics there, so they give the detail.
 */
export function problemMessage(error: unknown, fallback: string): string {
  const messages = validationErrors(error).map((e) => e.message)
  return messages.length > 0 ? messages.join('; ') : problemDetail(error, fallback)
}

// Whether a location is the prefix itself or a member or item under it.
function isUnder(location: string, prefix: string): boolean {
  return location === prefix || location.startsWith(`${prefix}.`) || location.startsWith(`${prefix}[`)
}

/**
 * Sorts a 422's messages by form field. `locations` maps a location prefix, such as
 * `body.config.url`, to a field name; the longest matching prefix wins, and a prefix matches
 * at '.', '[' or the end. `rest` holds every message that matches none, and the detail when
 * the problem lists no messages.
 */
export function splitFieldErrors<K extends string>(
  error: unknown,
  locations: Record<string, K>,
  fallback: string,
): { fields: Partial<Record<K, string>>; rest: string[] } {
  const errors = validationErrors(error)
  if (errors.length === 0) return { fields: {}, rest: [problemDetail(error, fallback)] }

  const prefixes = Object.keys(locations).sort((a, b) => b.length - a.length)
  const fields: Partial<Record<K, string>> = {}
  const rest: string[] = []
  for (const { location, message } of errors) {
    const prefix = prefixes.find((p) => isUnder(location, p))
    if (prefix === undefined) {
      rest.push(message)
      continue
    }
    const field = locations[prefix]!
    fields[field] = fields[field] ? `${fields[field]}; ${message}` : message
  }
  return { fields, rest }
}

/**
 * Returns a 422's messages at or under the named members of `base`, with locations relative to
 * it: under `body.query_json`, `body.query_json.conditions[2].value` becomes
 * `conditions[2].value`. For an editor that places the messages of its own part of the body.
 */
export function errorsUnder(error: unknown, base: string, members: string[]): FieldError[] {
  return validationErrors(error)
    .filter(({ location }) => members.some((member) => isUnder(location, `${base}.${member}`)))
    .map(({ location, message }) => ({ location: location.slice(base.length + 1), message }))
}

// What the server says of any failure of its own, and of something missing that it does not name.
// The fallback says more.
const UNSPECIFIC = ['internal error', 'not found']

// What the server says when the user's role in the organization, or in the installation, is too low.
const FORBIDDEN = ['forbidden', 'forbidden: site admin required']
/** What problemDetail returns for a refusal by role. */
export const NO_PERMISSION = 'You do not have permission to do this.'

/** Returns the problem detail, or the fallback when the error carries none that helps the user. */
export function problemDetail(error: unknown, fallback: string): string {
  if (typeof error !== 'object' || error === null) return fallback
  const detail = (error as { detail?: unknown }).detail
  if (typeof detail !== 'string' || detail === '' || UNSPECIFIC.includes(detail)) return fallback
  return FORBIDDEN.includes(detail) ? NO_PERMISSION : detail
}

/**
 * Whether a failed request may have done its work all the same: the connection broke or no answer
 * came in time (which the client reports as a 503 and a 504), or a proxy answered in place of the
 * server.
 */
export function isUnconfirmed(response: Response): boolean {
  return response.status >= 502 && response.status <= 504
}

/**
 * The text for a creation that is unconfirmed. Trying again could make a second one, or find the
 * name in use. `where` tells where on the page it would be.
 */
export function maybeCreated(what: string, where = 'in the list'): string {
  return `No answer came back, so the ${what} may have been created all the same. Look for it ${where} before you try again.`
}

/** The text for an edit that is unconfirmed, where saving again does no harm. */
export const MAYBE_SAVED =
  'No answer came back, so the changes may have been saved all the same. You can save them again.'
