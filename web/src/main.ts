// ABOUTME: Application entry point — initializes Vue, Pinia, and Router.
// ABOUTME: Mounts the app to the DOM.

import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router, { handlePasswordChangeRequired } from './router'
import { setOrgAccessHandler, setPasswordChangeRequiredHandler } from './lib/api/client'
import { dropUnsavedChanges } from './composables/useUnsavedChanges'
import { onSignedInUserChangedElsewhere, useAuthStore } from './stores/auth'
import './assets/main.css'

const app = createApp(App)
app.use(createPinia())
app.use(router)

// A session flagged for a password change mid-session gets 403 on every other
// request; it is ended so the user signs in again and sets the new password.
setPasswordChangeRequiredHandler(() => handlePasswordChangeRequired(router))
// A site admin can suspend or unsuspend an org after the session loaded its memberships;
// each org-scoped response updates the membership, so the org switcher and the
// suspension banner follow it.
setOrgAccessHandler((orgId, suspended) => useAuthStore().setOrgSuspended(orgId, suspended))
// Reloading drops everything loaded for the earlier user, and the route guard
// then asks the server who is signed in. Unsaved changes must not hold it up: they would
// be saved as the other user.
onSignedInUserChangedElsewhere(() => {
  dropUnsavedChanges()
  window.location.reload()
})
app.config.errorHandler = (err, instance, info) => {
  console.error('Unhandled error:', err, info)
}

app.mount('#app')
