<!-- ABOUTME: Account page card for the signed-in user's email address: whether it is verified, and a way to verify it. -->
<!-- ABOUTME: Asks the server for the state again, because the link in the email is mostly opened in another tab. -->

<script setup lang="ts">
import { computed, nextTick, onMounted, useTemplateRef, watch } from 'vue'
import { useAuthStore } from '@/stores/auth'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import SendVerificationEmail from './SendVerificationEmail.vue'

const auth = useAuthStore()
const heading = useTemplateRef<HTMLElement>('heading')
const verification = useTemplateRef<HTMLElement>('verification')

const verified = computed(() => auth.user?.email_verified === true)

/** Loads the user again. What is on screen stays when that fails. */
async function refresh() {
  await auth.fetchMe().catch(() => false)
}

// Once the address is verified, the button is gone. Focus that was on it goes to the heading.
watch(verified, async () => {
  if (!verification.value?.contains(document.activeElement)) return
  await nextTick()
  heading.value?.focus()
})

onMounted(() => {
  if (!verified.value) void refresh()
})
</script>

<template>
  <Card>
    <CardHeader>
      <CardTitle>
        <span ref="heading" tabindex="-1" class="outline-none">Email address</span>
      </CardTitle>
    </CardHeader>
    <CardContent class="space-y-4">
      <p class="flex flex-wrap items-center gap-2 text-sm">
        <span class="wrap-anywhere">{{ auth.user?.email }}</span>
        <span aria-live="polite">
          <Badge :variant="verified ? 'secondary' : 'outline'" data-testid="email-state">
            {{ verified ? 'Verified' : 'Not verified' }}
          </Badge>
        </span>
      </p>
      <div v-if="!verified" ref="verification" class="space-y-4">
        <p class="text-sm text-muted-foreground">
          Open the link in the verification email to show that this address is yours. The link works once and expires.
        </p>
        <SendVerificationEmail @answered="refresh" />
      </div>
    </CardContent>
  </Card>
</template>
