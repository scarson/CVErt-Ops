// ABOUTME: Application entry point — initializes Vue, Pinia, and Router.
// ABOUTME: Mounts the app to the DOM.

import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router, { handlePasswordChangeRequired } from './router'
import { setOrgSuspendedHandler, setPasswordChangeRequiredHandler } from './lib/api/client'
import { useAuthStore } from './stores/auth'
import './assets/main.css'

const app = createApp(App)
app.use(createPinia())
app.use(router)

// A session flagged for a password change mid-session gets 403 on every other
// request; it is ended so the user signs in again and sets the new password.
setPasswordChangeRequiredHandler(() => handlePasswordChangeRequired(router))
// An org suspended after the session loaded its memberships answers 403 org_suspended;
// reloading the memberships updates the org switcher and the suspension banner.
let refreshingMemberships = false
setOrgSuspendedHandler(() => {
  if (refreshingMemberships) return
  refreshingMemberships = true
  void useAuthStore()
    .fetchMe()
    .finally(() => {
      refreshingMemberships = false
    })
})
app.config.errorHandler = (err, instance, info) => {
  console.error('Unhandled error:', err, info)
}

app.mount('#app')
