// ABOUTME: Carries the page a user asked for through signing in, as the `redirect` query parameter.
// ABOUTME: Remembers it in session storage while a GitHub or Google sign-in takes the browser out of the app.

import type { LocationQuery } from 'vue-router'

const REMEMBERED_KEY = 'signInRedirect'

/**
 * The page asked for, if any. Anyone can write this value into a link, so give
 * it only to the router, which resolves whatever it holds as a path of the app;
 * never assign it to window.location.
 */
export function redirectFrom(query: LocationQuery): string | undefined {
  return typeof query.redirect === 'string' && query.redirect !== '' ? query.redirect : undefined
}

/** The path of a sign-in page that keeps the page asked for. */
export function withRedirect(path: string, redirect: string | undefined): string {
  return redirect ? `${path}?redirect=${encodeURIComponent(redirect)}` : path
}

/** Leaves the app to sign in with a provider, remembering the page asked for. */
export function signInWithProvider(provider: 'github' | 'google', redirect: string | undefined) {
  if (redirect) {
    sessionStorage.setItem(REMEMBERED_KEY, redirect)
  } else {
    forgetRememberedRedirect()
  }
  window.location.href = `/api/v1/auth/oauth/${provider}`
}

/** Returns the page remembered by signInWithProvider, once. */
export function takeRememberedRedirect(): string | undefined {
  const redirect = sessionStorage.getItem(REMEMBERED_KEY) ?? undefined
  forgetRememberedRedirect()
  return redirect
}

/** Forgets the page remembered by signInWithProvider, for a user who then signed in without the provider. */
export function forgetRememberedRedirect() {
  sessionStorage.removeItem(REMEMBERED_KEY)
}
