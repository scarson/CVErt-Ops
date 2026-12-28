// ABOUTME: Vue Router configuration with auth and org guards.
// ABOUTME: Redirects unauthenticated users to login, org-less users to create-org; ends sessions that must set a new password.

import { nextTick } from 'vue'
import {
  createRouter,
  createWebHistory,
  type NavigationGuardWithThis,
  type NavigationHookAfter,
  type RouteRecordRaw,
  type Router,
} from 'vue-router'
import { unsavedChangesGuard } from '@/composables/useUnsavedChanges'
import { redirectFrom, takeRememberedRedirect } from '@/lib/signInRedirect'
import { orgAreas } from '@/router/areas'
import { useAuthStore } from '@/stores/auth'

// Exported for test access.
export const routes: RouteRecordRaw[] = [
  // ── Public routes ──────────────────────────────────────────────
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Log In' },
  },
  {
    path: '/register',
    name: 'register',
    component: () => import('@/views/RegisterView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Register' },
  },
  {
    path: '/invitations/:token',
    name: 'invitation',
    component: () => import('@/views/InvitationView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Invitation' },
  },
  {
    path: '/forgot-password',
    name: 'forgot-password',
    component: () => import('@/views/ForgotPasswordView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Forgot Password' },
  },
  {
    path: '/reset-password',
    name: 'reset-password',
    component: () => import('@/views/ResetPasswordView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Reset Password' },
  },
  {
    path: '/verify-email',
    name: 'verify-email',
    component: () => import('@/views/VerifyEmailView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Verify Email' },
  },

  // ── Authenticated routes ───────────────────────────────────────
  {
    path: '/create-org',
    name: 'create-org',
    component: () => import('@/views/CreateOrgView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: false, title: 'Create Organization' },
  },
  {
    path: '/cves',
    name: 'cve-search',
    component: () => import('@/views/CveSearchView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'CVE Search' },
  },
  {
    path: '/cves/:cveId',
    name: 'cve-detail',
    component: () => import('@/views/CveDetailView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'CVE Detail' },
  },
  {
    path: '/watchlists',
    name: 'watchlists',
    component: () => import('@/views/WatchlistListView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Watchlists' },
  },
  {
    path: '/watchlists/:id',
    name: 'watchlist-detail',
    component: () => import('@/views/WatchlistDetailView.vue'),
    // Another watchlist gets a page of its own, with nothing left of the one before.
    props: (route) => ({ key: route.params.id }),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Watchlist' },
  },
  {
    path: '/settings/members',
    name: 'members',
    component: () => import('@/views/MembersView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Members' },
  },
  {
    path: '/settings/groups',
    name: 'groups',
    component: () => import('@/views/GroupsView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: true, title: 'Groups' },
  },
  ...orgAreas.flatMap((area) => area.routes),
  {
    path: '/settings/account',
    name: 'account',
    component: () => import('@/views/AccountView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresOrg: false, title: 'Account' },
  },
  // ── Admin routes (site admin only) ───────────────────────────
  {
    path: '/admin/dashboard',
    name: 'admin-dashboard',
    component: () => import('@/views/admin/AdminDashboardView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'Admin Dashboard' },
  },
  {
    path: '/admin/orgs',
    name: 'admin-orgs',
    component: () => import('@/views/admin/AdminOrgsView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'Organizations' },
  },
  {
    path: '/admin/users',
    name: 'admin-users',
    component: () => import('@/views/admin/AdminUsersView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'Users' },
  },
  {
    path: '/admin/feeds',
    name: 'admin-feeds',
    component: () => import('@/views/admin/AdminFeedsView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'Feed Status' },
  },
  {
    path: '/admin/deliveries',
    name: 'admin-deliveries',
    component: () => import('@/views/admin/AdminDeliveriesView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'Deliveries' },
  },
  {
    path: '/admin/audit-log',
    name: 'admin-audit-log',
    component: () => import('@/views/admin/AdminAuditLogView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'Audit Log' },
  },
  {
    path: '/admin/system',
    name: 'admin-system',
    component: () => import('@/views/admin/AdminSystemView.vue'),
    meta: { layout: 'authenticated', requiresAuth: true, requiresAdmin: true, title: 'System' },
  },

  // ── Redirects ──────────────────────────────────────────────────
  // A completed GitHub or Google sign-in arrives at the root.
  {
    path: '/',
    redirect: () => takeRememberedRedirect() ?? '/cves',
  },

  // ── 404 ────────────────────────────────────────────────────────
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: { layout: 'public', requiresAuth: false, title: 'Not Found' },
  },
]

// Exported for test access.
export const authGuard: NavigationGuardWithThis<undefined> = async (to) => {
  const auth = useAuthStore()

  // Try to restore session on first navigation.
  if (!auth.isAuthenticated && !auth.sessionChecked) {
    await auth.fetchMe()
  }

  // A full session of a user who must set a new password is always stale: the
  // forced reset also invalidated it, and the server refuses its password
  // change. End it; the checks below then send the user to the login page.
  if (auth.isAuthenticated && auth.user?.force_password_reset) {
    await auth.endSessionForPasswordReset()
  }

  const requiresAuth = to.meta.requiresAuth !== false
  const requiresOrg = to.meta.requiresOrg === true

  // Redirect unauthenticated users to login.
  if (requiresAuth && !auth.isAuthenticated) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }

  // Redirect authenticated users away from public-only pages, to the page asked
  // for. The router resolves it as a path of the app, whatever it holds.
  if (
    !requiresAuth &&
    auth.isAuthenticated &&
    (to.name === 'login' || to.name === 'register')
  ) {
    return redirectFrom(to.query) ?? { name: 'cve-search' }
  }

  // Redirect to create-org if user has no orgs.
  if (requiresOrg && auth.isAuthenticated && !auth.user?.orgs?.length) {
    return { name: 'create-org' }
  }

  // Redirect non-admin users away from admin routes.
  if (to.meta.requiresAdmin === true && !auth.isSiteAdmin) {
    return { name: 'cve-search' }
  }

  // Auto-select first org if user has orgs but none selected.
  if (
    requiresOrg &&
    auth.isAuthenticated &&
    !auth.activeOrgId &&
    auth.user?.orgs &&
    auth.user.orgs.length > 0
  ) {
    auth.setActiveOrg(auth.user.orgs[0]!.org_id)
  }
}

// Responds to a request the server refused until the password is changed: an
// administrator forced a reset after this session's user was loaded. Ends the
// session and sends the user to sign in again. Exported for test access.
export async function handlePasswordChangeRequired(target: Router) {
  const auth = useAuthStore()
  await auth.endSessionForPasswordReset()
  const current = target.currentRoute.value
  if (current.name !== 'login') {
    await target.push({ name: 'login', query: { redirect: current.fullPath } })
  }
}

// Exported for test access.
export const titleGuard: NavigationHookAfter = (to, from, failure) => {
  // A navigation that did not happen, such as one the user took back to keep their changes.
  if (failure) return

  const title = typeof to.meta.title === 'string'
    ? to.meta.title
    : typeof to.name === 'string'
      ? to.name.split('-').map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(' ')
      : ''
  document.title = title ? `${title} | CVErt Ops` : 'CVErt Ops'

  // A filter kept in the URL query changes the route but not the page, and keeps its focus.
  if (to.path === from.path) return

  // Focus the page heading for screen reader announcement
  nextTick(() => {
    const heading = document.querySelector('h1')
    if (heading instanceof HTMLElement) {
      heading.setAttribute('tabindex', '-1')
      heading.focus()
    }
  })
}

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach(authGuard)
// After the auth guard, which can end the session, and with it what the user could still save.
router.beforeEach(unsavedChangesGuard)
router.afterEach(titleGuard)

export default router
