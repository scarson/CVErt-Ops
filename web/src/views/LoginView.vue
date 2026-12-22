<!-- ABOUTME: Login page with email/password form, OAuth provider buttons, and the follow-up sign-in steps. -->
<!-- ABOUTME: Renders the step the server still requires (MFA, forced password change, MFA enrollment) after a password or provider sign-in, then redirects. -->

<script setup lang="ts">
import { computed, ref, onMounted, watch } from 'vue'
import { useRoute, useRouter, RouterLink } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { PROBLEM_PENDING_SESSION_INVALID } from '@/lib/api/problems'
import {
  forgetRememberedRedirect,
  redirectFrom,
  signInWithProvider,
  takeRememberedRedirect,
  withRedirect,
} from '@/lib/signInRedirect'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Github } from 'lucide-vue-next'
import MfaChallengeStep from '@/components/auth/MfaChallengeStep.vue'
import ForcedPasswordStep from '@/components/auth/ForcedPasswordStep.vue'
import MfaEnrollStep from '@/components/auth/MfaEnrollStep.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const email = ref('')
const password = ref('')
const error = ref('')
const submitting = ref(false)
const githubEnabled = ref(false)
const googleEnabled = ref(false)
const hasOAuth = ref(false)
// Restoring a sign-in that a provider redirect left pending, and an error the
// redirect reported; both come from the query. `resuming` starts true for a
// resume so the password form never renders before the steps are known.
const resuming = ref(route.query.continue === '1')
const redirectError = ref('')

const SUPPORTED_STEPS = ['mfa_challenge', 'password_reset', 'mfa_enrollment_required']
const currentStep = computed(() => auth.pendingSteps[0] ?? null)
const unsupportedStep = computed(
  () => currentStep.value !== null && !SUPPORTED_STEPS.includes(currentStep.value),
)

const redirect = computed(() => redirectFrom(route.query))

function goToRedirect() {
  forgetRememberedRedirect()
  router.push(redirect.value ?? '/cves')
}

// Clearing the last step unmounts its component, and Vue drops what an unmounted
// component emits, so the loaded user is what tells that a step ended the sign-in.
// A password that signs in alone is handled by onSubmit.
watch(
  () => auth.isAuthenticated,
  (signedIn) => {
    if (signedIn && !submitting.value) goToRedirect()
  },
)

async function loadProviders() {
  const { data } = await client.GET('/auth/providers')
  if (data) {
    githubEnabled.value = data.github === true
    googleEnabled.value = data.google === true
    hasOAuth.value = githubEnabled.value || googleEnabled.value
  }
}

async function restorePendingSignIn() {
  resuming.value = true
  try {
    const result = await auth.resumeSignIn()
    // An expired sign-in is reported by the store's sign-in notice.
    if (!result.ok && result.problemType !== PROBLEM_PENDING_SESSION_INVALID) {
      redirectError.value = result.error ?? 'Could not continue sign-in'
    }
  } catch {
    // The request rejected, for example on a body that is not JSON.
    redirectError.value = 'Could not continue sign-in'
  } finally {
    resuming.value = false
  }
}

// GitHub, Google and SSO sign-in redirect here with `continue=1` when steps
// remain, or with `error` when the sign-in was refused. Both parameters are
// removed from the URL once read, so a reload does not repeat them. The page
// asked for before leaving for the provider goes back into the URL. Any other
// arrival here means that sign-in was abandoned, and its page is forgotten.
async function handleRedirectQuery() {
  const remembered = takeRememberedRedirect()
  if (route.query.continue === undefined && route.query.error === undefined) return

  try {
    if (route.query.error === 'account_disabled') {
      redirectError.value = 'This account is disabled.'
    }
    if (route.query.continue === '1') {
      await restorePendingSignIn()
    }
  } finally {
    const query = { ...route.query }
    delete query.continue
    delete query.error
    if (remembered && !redirect.value) query.redirect = remembered
    await router.replace({ query })
  }
}

onMounted(async () => {
  await Promise.all([loadProviders(), handleRedirectQuery()])
})

async function onSubmit() {
  error.value = ''
  redirectError.value = ''
  submitting.value = true

  try {
    const result = await auth.login(email.value, password.value)

    if (result.success) {
      goToRedirect()
    } else if (auth.pendingSteps.length > 0) {
      // The password has done its job; do not keep it around during the steps.
      password.value = ''
    } else {
      error.value = result.error ?? 'Login failed'
    }
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <Card>
    <CardContent v-if="currentStep">
      <div v-if="unsupportedStep" class="space-y-4">
        <p class="text-sm text-destructive" role="alert">
          This account needs a sign-in step that cannot be completed in this app. Contact your administrator.
        </p>
        <Button variant="outline" class="w-full" @click="auth.cancelSignIn()">Back to log in</Button>
      </div>
      <MfaChallengeStep v-else-if="currentStep === 'mfa_challenge'" @complete="goToRedirect" />
      <ForcedPasswordStep v-else-if="currentStep === 'password_reset'" @complete="goToRedirect" />
      <MfaEnrollStep v-else @complete="goToRedirect" />
    </CardContent>
    <CardHeader v-if="!currentStep" class="text-center">
      <CardTitle class="text-xl">Log in to your account</CardTitle>
      <!-- Rendered before its text changes, so screen readers announce the change. -->
      <div role="status" data-testid="sign-in-status">
        <!-- The page asked for can still be loading; the form would look like a failed sign-in. -->
        <p v-if="auth.isAuthenticated" class="text-sm text-muted-foreground">Signed in. Opening the page...</p>
        <p v-else-if="resuming" class="text-sm text-muted-foreground" data-testid="resuming-sign-in">
          Continuing sign-in...
        </p>
        <p v-else-if="auth.signInNotice" class="text-sm text-muted-foreground" data-testid="sign-in-notice">
          {{ auth.signInNotice }}
        </p>
      </div>
    </CardHeader>
    <CardContent v-if="!currentStep && !resuming && !auth.isAuthenticated">
      <p v-if="redirectError" class="mb-4 text-sm text-destructive" role="alert" data-testid="redirect-error">
        {{ redirectError }}
      </p>
      <form class="space-y-4" @submit.prevent="onSubmit">
        <div class="space-y-2">
          <Label for="email">Email</Label>
          <Input
            id="email"
            v-model="email"
            type="email"
            placeholder="you@example.com"
            required
            autocomplete="email"
            :aria-invalid="!!error || undefined"
            :aria-describedby="error ? 'login-error' : undefined"
          />
        </div>
        <div class="space-y-2">
          <Label for="password">Password</Label>
          <Input
            id="password"
            v-model="password"
            type="password"
            placeholder="Enter your password"
            required
            autocomplete="current-password"
            :aria-invalid="!!error || undefined"
            :aria-describedby="error ? 'login-error' : undefined"
          />
          <div class="text-right">
            <RouterLink to="/forgot-password" class="text-xs text-muted-foreground underline underline-offset-4 hover:text-primary">
              Forgot password?
            </RouterLink>
          </div>
        </div>

        <p v-if="error" id="login-error" class="text-sm text-destructive" role="alert">{{ error }}</p>

        <Button type="submit" class="w-full" :disabled="submitting">
          {{ submitting ? 'Logging in...' : 'Log in' }}
        </Button>
      </form>

      <template v-if="hasOAuth">
        <div class="relative my-6 flex items-center">
          <Separator class="flex-1" />
          <span class="px-3 text-xs text-muted-foreground">or continue with</span>
          <Separator class="flex-1" />
        </div>

        <div class="flex gap-3" :class="githubEnabled && googleEnabled ? 'grid grid-cols-2' : ''">
          <Button v-if="githubEnabled" variant="outline" type="button" class="flex-1" @click="signInWithProvider('github', redirect)">
            <Github class="mr-2 size-4" aria-hidden="true" />
            GitHub
          </Button>
          <Button v-if="googleEnabled" variant="outline" type="button" class="flex-1" @click="signInWithProvider('google', redirect)">
            Google
          </Button>
        </div>
      </template>

      <p class="mt-6 text-center text-sm text-muted-foreground">
        Don't have an account?
        <RouterLink :to="withRedirect('/register', redirect)" class="font-medium text-foreground underline underline-offset-4 hover:text-primary">
          Register
        </RouterLink>
      </p>
    </CardContent>
  </Card>
</template>
