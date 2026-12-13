// ABOUTME: Application entry point — initializes Vue, Pinia, and Router.
// ABOUTME: Mounts the app to the DOM.

import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router, { handlePasswordChangeRequired } from './router'
import { setPasswordChangeRequiredHandler } from './lib/api/client'
import './assets/main.css'

const app = createApp(App)
app.use(createPinia())
app.use(router)

// A session flagged for a password change mid-session gets 403 on every other
// request; it is ended so the user signs in again and sets the new password.
setPasswordChangeRequiredHandler(() => handlePasswordChangeRequired(router))
app.config.errorHandler = (err, instance, info) => {
  console.error('Unhandled error:', err, info)
}

app.mount('#app')
