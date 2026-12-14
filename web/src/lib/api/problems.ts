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
/** A site admin has suspended the organization the request acts in. */
export const PROBLEM_ORG_SUSPENDED = 'urn:cvert:error:org_suspended'
/** The account must change its password before using the app. */
export const PROBLEM_PASSWORD_CHANGE_REQUIRED = 'password_change_required'

/** Returns the problem type, or undefined for untyped (`about:blank`) problems. */
export function problemType(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null) return undefined
  const type = (error as { type?: unknown }).type
  if (typeof type !== 'string' || type === '' || type === 'about:blank') return undefined
  return type
}

/**
 * Returns the text to show a user for a failed request. A 422 names each
 * problem in errors[], because its detail only says that validation failed.
 * Other statuses can carry decoder diagnostics there, so they give the detail.
 */
export function problemMessage(error: unknown, fallback: string): string {
  if (typeof error === 'object' && error !== null) {
    const { status, errors } = error as { status?: unknown; errors?: unknown }
    if (status === 422 && Array.isArray(errors)) {
      const messages = errors
        .map((e: unknown) => (typeof e === 'object' && e !== null ? (e as { message?: unknown }).message : undefined))
        .filter((m): m is string => typeof m === 'string' && m !== '')
        .join('; ')
      if (messages) return messages
    }
  }
  return problemDetail(error, fallback)
}

/** Returns the problem detail, or the fallback when the error carries none. */
export function problemDetail(error: unknown, fallback: string): string {
  if (typeof error !== 'object' || error === null) return fallback
  const detail = (error as { detail?: unknown }).detail
  return typeof detail === 'string' && detail !== '' ? detail : fallback
}
