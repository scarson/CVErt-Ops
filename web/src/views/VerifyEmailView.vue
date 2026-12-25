<!-- ABOUTME: Email verification page — auto-submits the token from the URL on mount. -->
<!-- ABOUTME: Shows loading, success, or error state, and sends a signed-in user another verification email. -->

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { useRoute, RouterLink } from 'vue-router'
import { withRedirect } from '@/lib/signInRedirect'
import { useAuthStore } from '@/stores/auth'
import SendVerificationEmail from '@/components/account/SendVerificationEmail.vue'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'

const route = useRoute()
const auth = useAuthStore()

const token = computed(() => (route.query.token as string) || '')
const loading = ref(true)
const success = ref(false)
const error = ref('')

onMounted(async () => {
  if (!token.value) {
    loading.value = false
    // A signed-in user can come here only to ask for another email.
    if (!auth.isAuthenticated) error.value = 'No verification token found in URL.'
    return
  }

  const result = await auth.verifyEmail(token.value)
  loading.value = false

  if (result.success) {
    success.value = true
  } else {
    error.value = result.error ?? 'Verification failed'
  }
})
</script>

<template>
  <Card>
    <CardHeader class="text-center">
      <CardTitle class="text-xl">Email Verification</CardTitle>
    </CardHeader>
    <CardContent class="text-center">
      <p v-if="loading" class="text-sm text-muted-foreground">
        Verifying your email...
      </p>

      <template v-else-if="success">
        <p class="text-sm text-muted-foreground">
          Your email has been verified successfully.
        </p>
        <p class="mt-4">
          <RouterLink to="/login" class="font-medium text-foreground underline underline-offset-4 hover:text-primary">
            Go to login
          </RouterLink>
        </p>
      </template>

      <template v-else>
        <p v-if="error" class="mb-4 text-sm text-destructive" role="alert">
          {{ error }}
        </p>
        <template v-if="auth.isAuthenticated">
          <p class="text-sm wrap-anywhere text-muted-foreground">
            A verification link works once and expires. We can send another one to {{ auth.user?.email }}.
          </p>
          <SendVerificationEmail class="mt-4" />
        </template>
        <template v-else>
          <p class="text-sm text-muted-foreground">
            The verification link may have expired. Log in to get another verification email.
          </p>
          <p class="mt-4">
            <RouterLink
              :to="withRedirect('/login', '/verify-email')"
              class="font-medium text-foreground underline underline-offset-4 hover:text-primary"
            >
              Go to login
            </RouterLink>
          </p>
        </template>
      </template>
    </CardContent>
  </Card>
</template>
