<!-- ABOUTME: Signs the user out and brings them back to this page after the next sign-in. -->
<!-- ABOUTME: For a change that an account without a password can make only soon after signing in. -->

<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Button } from '@/components/ui/button'
import { useAuthStore } from '@/stores/auth'

/** `notice` is what the login page says the sign-in is for. */
const props = defineProps<{ notice: string }>()

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const signingOut = ref(false)
const error = ref('')

async function signInAgain() {
  signingOut.value = true
  error.value = ''
  const result = await auth.logout()
  signingOut.value = false
  if (!result.success) {
    error.value = result.error ?? 'Could not sign out'
    return
  }
  auth.signInNotice = props.notice
  router.push({ name: 'login', query: { redirect: route.fullPath } })
}
</script>

<template>
  <p v-if="error" class="text-destructive" role="alert">{{ error }}</p>
  <Button variant="outline" data-testid="sign-in-again" :disabled="signingOut" @click="signInAgain">
    Sign out and sign in again
  </Button>
</template>
