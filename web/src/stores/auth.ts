// ABOUTME: Auth store -- manages user session, org context, login/logout, and pending sign-in steps.
// ABOUTME: Active org persisted in localStorage for page-refresh survival.

import { defineStore, type Pinia } from 'pinia'
import { ref, computed } from 'vue'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import {
  PROBLEM_INVALID_CODE,
  PROBLEM_PENDING_SESSION_INVALID,
  problemDetail,
  problemType,
} from '@/lib/api/problems'

export type User = components['schemas']['MeOutputBody']
export type UserOrg = components['schemas']['OrgEntry']
export type MfaMethod = 'totp' | 'email_otp'
export type MfaVerifyMethod = MfaMethod | 'recovery'

/** Outcome of one sign-in step; `complete` means the user is now fully signed in. */
export interface StepResult {
  ok: boolean
  complete?: boolean
  error?: string
  problemType?: string
}

const ACTIVE_ORG_KEY = 'activeOrgId'
// Tells the browser's other tabs who is signed in.
const SIGNED_IN_USER_KEY = 'signedInUserId'
const SIGN_IN_EXPIRED_NOTICE = 'Your sign-in session expired. Sign in again.'
const USER_NOT_LOADED_NOTICE = 'Sign-in could not be completed. Sign in again.'
const PASSWORD_RESET_REQUIRED_NOTICE = 'An administrator requires a new password. Sign in to set one.'

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const activeOrgId = ref<string | null>(null)
  const sessionChecked = ref(false)

  // Pending sign-in: the steps the server still requires after the password or
  // a provider sign-in (mfa_challenge, password_reset, mfa_enrollment_required),
  // in server order.
  // The pending token itself is an HttpOnly cookie the SPA cannot read.
  const pendingSteps = ref<string[]>([])
  const mfaMethods = ref<string[]>([])
  const signInEmail = ref('')
  const signInNotice = ref('')

  const isAuthenticated = computed(() => user.value !== null)
  const isSiteAdmin = computed(() => user.value?.is_site_admin === true)

  const activeOrg = computed(() => {
    if (!user.value || !activeOrgId.value) return null
    return user.value.orgs?.find((o) => o.org_id === activeOrgId.value) ?? null
  })

  function setActiveOrg(orgId: string) {
    activeOrgId.value = orgId
    localStorage.setItem(ACTIVE_ORG_KEY, orgId)
  }

  // Records an org's suspension learned after the memberships were loaded (an org-scoped
  // response, or a site admin suspending an org they belong to), so the switcher and
  // banner follow it.
  function setOrgSuspended(orgId: string, suspended: boolean) {
    const org = user.value?.orgs?.find((o) => o.org_id === orgId)
    if (org) {
      org.suspended = suspended
    }
  }

  // Records the user's role in an org as the server gave it after the memberships were loaded, so
  // the pages show the controls that the server still accepts from them.
  function setOrgRole(orgId: string, role: string) {
    const org = user.value?.orgs?.find((o) => o.org_id === orgId)
    if (org) {
      org.role = role
    }
  }

  // Drops an org that the user is no longer a member of. While none is active, the next page that
  // needs one takes another of theirs, or leads to the page that creates one.
  function removeOrg(orgId: string) {
    if (!user.value) return
    user.value = { ...user.value, orgs: (user.value.orgs ?? []).filter((o) => o.org_id !== orgId) }
    if (activeOrgId.value === orgId) clearActiveOrg()
  }

  // Records an org the user created, for when their memberships could not be loaded after it.
  // The server makes the creator its owner.
  function addCreatedOrg({ org_id, name }: Pick<UserOrg, 'org_id' | 'name'>) {
    if (!user.value) return
    const org: UserOrg = { org_id, name, role: 'owner', suspended: false }
    user.value = { ...user.value, orgs: [...(user.value.orgs ?? []), org] }
  }

  function clearActiveOrg() {
    activeOrgId.value = null
    localStorage.removeItem(ACTIVE_ORG_KEY)
  }

  function loadPersistedOrg() {
    const stored = localStorage.getItem(ACTIVE_ORG_KEY)
    if (stored) {
      activeOrgId.value = stored
    }
  }

  async function fetchMe(): Promise<boolean> {
    const { data, error } = await client.GET('/auth/me')
    sessionChecked.value = true
    if (error || !data) {
      return false
    }
    user.value = data
    localStorage.setItem(SIGNED_IN_USER_KEY, data.user_id)
    // The choice of another tab since is for that tab.
    if (!activeOrgId.value) loadPersistedOrg()

    // Validate persisted org is still in user's org list.
    if (activeOrgId.value) {
      const stillMember = user.value.orgs?.some((o) => o.org_id === activeOrgId.value) ?? false
      if (!stillMember) clearActiveOrg()
    }

    // Auto-select if user has exactly one org.
    if (!activeOrgId.value && user.value.orgs?.length === 1) {
      setActiveOrg(user.value.orgs[0]!.org_id)
    }

    return true
  }

  // Signs in with email and password. `success` means fully signed in; when the
  // server requires more steps, `pendingSteps` is set and success is false
  // without an error.
  async function login(
    email: string,
    password: string,
  ): Promise<{ success: boolean; error?: string }> {
    signInNotice.value = ''
    const { data, error, response } = await client.POST('/auth/login', {
      body: { email, password },
    })
    if (!response.ok) {
      if (response.status === 401) {
        return { success: false, error: 'Invalid email or password' }
      }
      return { success: false, error: problemDetail(error, 'Login failed') }
    }
    const pending = data?.pending ?? []
    if (pending.length > 0) {
      setPendingSignIn(pending, data?.methods, email)
      return { success: false }
    }
    // The request rejects on a body that is not JSON, for example.
    const fetched = await fetchMe().catch(() => false)
    return { success: fetched }
  }

  // Records a sign-in that still has steps to complete.
  function setPendingSignIn(pending: string[], methods: string[] | null | undefined, email: string) {
    pendingSteps.value = pending
    mfaMethods.value = methods ?? []
    signInEmail.value = email
  }

  function resetSignIn() {
    pendingSteps.value = []
    mfaMethods.value = []
    signInEmail.value = ''
  }

  // Records the steps a completed step leaves; with none left, loads the user.
  async function advanceSignIn(pending: string[] | null | undefined): Promise<StepResult> {
    if (pending && pending.length > 0) {
      pendingSteps.value = pending
      return { ok: true, complete: false }
    }
    return finishSignIn()
  }

  // Ends the step flow once the server has issued full session cookies. The last
  // step stays on screen while the user loads. If that fails, the password form
  // replaces the step, so the store's notice says why.
  async function finishSignIn(): Promise<StepResult> {
    // The request rejects on a body that is not JSON, for example.
    const fetched = await fetchMe().catch(() => false)
    resetSignIn()
    if (!fetched) {
      signInNotice.value = USER_NOT_LOADED_NOTICE
      return { ok: false, error: USER_NOT_LOADED_NOTICE }
    }
    return { ok: true, complete: true }
  }

  // Sends the user back to the password form after the server rejected the
  // sign-in session (expired, invalidated, or belonging to another user).
  function expireSignIn() {
    resetSignIn()
    signInNotice.value = SIGN_IN_EXPIRED_NOTICE
  }

  // Ends an expired sign-in and returns the result every caller reports for it.
  function expiredSignIn(): StepResult {
    expireSignIn()
    return { ok: false, problemType: PROBLEM_PENDING_SESSION_INVALID, error: SIGN_IN_EXPIRED_NOTICE }
  }

  // Maps a failed step to a result; an invalid sign-in session sends the user
  // back to the password form. Callers decide failure on `response.ok`, not on
  // `error`: the client leaves `error` empty for a failure with an empty body.
  function stepFailure(response: Response, error: unknown, fallback: string): StepResult {
    const type = problemType(error)
    if (type === PROBLEM_INVALID_CODE) {
      return { ok: false, problemType: type, error: 'That code is not correct. Try again.' }
    }
    // Any other 401 during a pending sign-in means its session is gone: typed,
    // untyped (the pending cookie is no longer sent), or with no body at all.
    if (type === PROBLEM_PENDING_SESSION_INVALID || response.status === 401) {
      return expiredSignIn()
    }
    return { ok: false, problemType: type, error: problemDetail(error, fallback) }
  }

  // Restores a pending sign-in from the server after a GitHub, Google or SSO
  // sign-in redirected back with steps remaining. The pending token is an
  // HttpOnly cookie, so the steps and email come from the server.
  async function resumeSignIn(): Promise<StepResult> {
    const { data, error, response } = await client.GET('/auth/sign-in-state')
    if (!response.ok) return stepFailure(response, error, 'Could not continue sign-in')
    const pending = data?.pending ?? []
    if (pending.length === 0) return expiredSignIn()
    setPendingSignIn(pending, data?.methods, data?.email ?? '')
    signInNotice.value = ''
    return { ok: true }
  }

  // Asks the server to send an email code, or renews the session for TOTP.
  async function startMfaChallenge(method: MfaMethod): Promise<StepResult> {
    const { error, response } = await client.POST('/auth/mfa/challenge', { body: { method } })
    if (!response.ok) return stepFailure(response, error, 'Could not start verification')
    return { ok: true }
  }

  async function verifyMfa(
    method: MfaVerifyMethod,
    code: string,
    rememberDevice: boolean,
  ): Promise<StepResult> {
    const { data, error, response } = await client.POST('/auth/mfa/verify', {
      body: { method, code, remember_device: rememberDevice },
    })
    if (!response.ok) return stepFailure(response, error, 'Verification failed')
    return advanceSignIn(data?.pending)
  }

  // Sets a new password for a forced reset during sign-in. The server does not
  // ask for the current password here: it may be the compromised one.
  async function completeForcedPasswordChange(newPassword: string): Promise<StepResult> {
    const { data, error, response } = await client.POST('/auth/change-password', {
      body: { new_password: newPassword },
    })
    if (!response.ok) return stepFailure(response, error, 'Password change failed')
    return advanceSignIn(data?.pending)
  }

  // Abandons a pending sign-in. Logout expires the pending and enrollment cookies.
  async function cancelSignIn() {
    await client.POST('/auth/logout')
    resetSignIn()
    signInNotice.value = ''
  }

  // `status` is the HTTP status of a refusal. A request that never reached the
  // server has the client's status for it, 503.
  async function forgotPassword(
    email: string,
  ): Promise<{ success: boolean; error?: string; status?: number }> {
    const { error, response } = await client.POST('/auth/forgot-password', {
      body: { email },
    })
    if (!response.ok) {
      return { success: false, error: problemDetail(error, 'Request failed'), status: response.status }
    }
    return { success: true }
  }

  // Sets a new password with a reset token. A reset that leaves an MFA step
  // pending clears the session cookies, and every reset invalidates the reset
  // user's sessions, so the loaded user may be stale: local state is cleared and
  // the next navigation asks the server who is signed in.
  async function resetPassword(
    token: string,
    newPassword: string,
  ): Promise<{ success: boolean; error?: string }> {
    const { error } = await client.POST('/auth/reset-password', {
      body: { token, new_password: newPassword },
    })
    if (error) {
      return { success: false, error: (error as { detail?: string }).detail ?? 'Reset failed' }
    }
    clearAuth()
    return { success: true }
  }

  async function verifyEmail(token: string): Promise<{ success: boolean; error?: string }> {
    const { error } = await client.POST('/auth/verify-email', {
      body: { token },
    })
    if (error) {
      return { success: false, error: (error as { detail?: string }).detail ?? 'Verification failed' }
    }
    return { success: true }
  }

  // Clears local state only after the server has revoked the session; on failure the
  // session cookies are still valid, so the user must not be shown as logged out.
  async function logout(): Promise<{ success: boolean; error?: string }> {
    const { error } = await client.POST('/auth/logout')
    if (error) {
      return { success: false, error: (error as { detail?: string }).detail ?? 'Logout failed' }
    }
    clearAuth()
    return { success: true }
  }

  // Ends a full session whose user must set a new password. An administrator's
  // forced reset also invalidates the user's sessions, so the server refuses a
  // password change from this one; signing in again offers the password change
  // as a sign-in step. Local state is cleared even when logout fails.
  async function endSessionForPasswordReset() {
    await logout()
    clearAuth()
    // The session is known to be over: the next navigation must not load the
    // user again, which would repeat this if logout left the cookies in place.
    sessionChecked.value = true
    signInNotice.value = PASSWORD_RESET_REQUIRED_NOTICE
  }

  function clearAuth() {
    user.value = null
    clearActiveOrg()
    sessionChecked.value = false
    localStorage.removeItem(SIGNED_IN_USER_KEY)
  }

  return {
    user,
    activeOrgId,
    activeOrg,
    isAuthenticated,
    isSiteAdmin,
    sessionChecked,
    pendingSteps,
    mfaMethods,
    signInEmail,
    signInNotice,
    setActiveOrg,
    setOrgSuspended,
    setOrgRole,
    removeOrg,
    addCreatedOrg,
    loadPersistedOrg,
    fetchMe,
    login,
    resumeSignIn,
    startMfaChallenge,
    verifyMfa,
    completeForcedPasswordChange,
    finishSignIn,
    expireSignIn,
    cancelSignIn,
    forgotPassword,
    resetPassword,
    verifyEmail,
    logout,
    endSessionForPasswordReset,
    clearAuth,
  }
})

/**
 * Calls the handler when another tab signs this tab's user out or signs someone
 * else in. The tabs share one session cookie, so from then on this tab's
 * requests act as the other user while it still shows its own user's name, orgs
 * and data. Returns a function that stops listening.
 */
export function onSignedInUserChangedElsewhere(handler: () => void, pinia?: Pinia): () => void {
  // The browser sends storage events only to the other tabs.
  const listener = (event: StorageEvent) => {
    const user = useAuthStore(pinia).user
    if (event.key === SIGNED_IN_USER_KEY && user && event.newValue !== user.user_id) handler()
  }
  window.addEventListener('storage', listener)
  return () => window.removeEventListener('storage', listener)
}
