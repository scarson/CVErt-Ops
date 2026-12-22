// ABOUTME: The addresses an identity provider and the members need for SSO and SCIM.
// ABOUTME: Built from the browser's origin, which must match the server's EXTERNAL_URL.

const API_BASE = '/api/v1'

/** The two redirect URIs to register at the identity provider. */
export function ssoRedirectUris(origin: string): { signIn: string; link: string } {
  return {
    signIn: `${origin}${API_BASE}/auth/oidc/callback`,
    link: `${origin}${API_BASE}/auth/oidc/link-callback`,
  }
}

/** Where a member with a linked account signs in. */
export function ssoSignInUrl(origin: string, connectionId: string): string {
  return `${origin}${API_BASE}/auth/oidc/${connectionId}/login`
}

/** Where a signed-in member links their account to their identity at the provider. */
export function ssoLinkUrl(origin: string, orgId: string): string {
  return `${origin}${API_BASE}/orgs/${orgId}/sso/link`
}

/** The base URL an identity provider sends its SCIM requests to. */
export function scimBaseUrl(origin: string, orgId: string): string {
  return `${origin}${API_BASE}/orgs/${orgId}/scim/v2`
}

/**
 * Reports whether two URLs have the same scheme, host and port. The server keeps a stored
 * client secret only for the issuer origin it was saved for. A URL that does not parse has
 * no origin.
 */
export function sameOrigin(a: string, b: string): boolean {
  return URL.canParse(a) && URL.canParse(b) && new URL(a).origin === new URL(b).origin
}
