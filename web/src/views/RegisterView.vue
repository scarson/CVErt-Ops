<!-- ABOUTME: Registration page with email/password form and OAuth provider buttons. -->
<!-- ABOUTME: Handles invite-only mode errors and auto-logs in after successful registration. -->

<script setup lang="ts">
import { computed, ref, onMounted } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { useCheckedMessage } from '@/composables/useCheckedMessage'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { MIN_PASSWORD_LENGTH, validateNewPassword } from '@/lib/password'
import { forgetRememberedRedirect, redirectFrom, signInWithProvider, withRedirect } from '@/lib/signInRedirect'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Github } from 'lucide-vue-next'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const redirect = computed(() => redirectFrom(route.query))

const email = ref('')
const password = ref('')
const confirmPassword = ref('')
const displayName = ref('')
const passwordError = ref('')
// Why the registration was refused.
const error = ref('')
const submitting = ref(false)
const githubEnabled = ref(false)
const googleEnabled = ref(false)
const hasOAuth = ref(false)

onMounted(async () => {
  const { data } = await client.GET('/auth/providers')
  if (data) {
    githubEnabled.value = data.github === true
    googleEnabled.value = data.google === true
    hasOAuth.value = githubEnabled.value || googleEnabled.value
  }
})

const checkPasswords = () => validateNewPassword(password.value, confirmPassword.value)
useCheckedMessage(passwordError, checkPasswords)

async function onSubmit() {
  error.value = ''
  passwordError.value = checkPasswords()
  if (passwordError.value) return

  submitting.value = true

  try {
    const body: components['schemas']['RegisterInputBody'] = {
      email: email.value,
      password: password.value,
    }
    if (displayName.value.trim()) {
      body.display_name = displayName.value.trim()
    }

    const { error: apiError, response } = await client.POST('/auth/register', { body })

    if (apiError) {
      if (response?.status === 409) {
        error.value = 'Email already registered'
      } else if (response?.status === 403) {
        error.value = 'Registration is invite-only'
      } else {
        error.value = problemMessage(apiError, 'Registration failed')
      }
      return
    }

    // Auto-login after successful registration.
    const result = await auth.login(email.value, password.value)
    if (result.success) {
      forgetRememberedRedirect()
      // The router sends a user without an organization on to creating one. The first user has one.
      router.push(redirect.value ?? '/cves')
    } else {
      error.value = result.error ?? 'Login failed after registration'
    }
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <Card>
    <CardHeader class="text-center">
      <CardTitle class="text-xl">Create your account</CardTitle>
    </CardHeader>
    <CardContent>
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
            :aria-describedby="error ? 'register-error' : undefined"
          />
        </div>
        <div class="space-y-2">
          <Label for="display-name">Display name</Label>
          <Input
            id="display-name"
            v-model="displayName"
            maxlength="255"
            type="text"
            placeholder="Optional"
            autocomplete="name"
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
            :minlength="MIN_PASSWORD_LENGTH"
            autocomplete="new-password"
            :aria-invalid="!!(passwordError || error) || undefined"
            :aria-describedby="passwordError ? 'password-error password-hint' : error ? 'register-error password-hint' : 'password-hint'"
          />
          <p v-if="passwordError" id="password-error" class="text-sm text-destructive" role="alert">{{ passwordError }}</p>
          <p id="password-hint" class="text-xs text-muted-foreground">{{ MIN_PASSWORD_LENGTH }}+ characters</p>
        </div>
        <div class="space-y-2">
          <Label for="confirm-password">Confirm password</Label>
          <Input
            id="confirm-password"
            v-model="confirmPassword"
            type="password"
            placeholder="Confirm your password"
            required
            autocomplete="new-password"
            :aria-invalid="!!(passwordError || error) || undefined"
            :aria-describedby="passwordError ? 'password-error' : error ? 'register-error' : undefined"
          />
        </div>

        <p v-if="error" id="register-error" class="text-sm text-destructive" role="alert">{{ error }}</p>

        <Button type="submit" class="w-full" :disabled="submitting">
          {{ submitting ? 'Registering...' : 'Register' }}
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
        Already have an account?
        <RouterLink :to="withRedirect('/login', redirect)" class="font-medium text-foreground underline underline-offset-4 hover:text-primary">
          Log in
        </RouterLink>
      </p>
    </CardContent>
  </Card>
</template>
