<!-- ABOUTME: Enrolls an MFA method (authenticator app via QR code, or email codes), used at sign-in and in account settings. -->
<!-- ABOUTME: Emits 'enrolled' with any recovery codes, or the refusals the parent handles: an ended session, a sign-in too long ago. -->

<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { renderSVG } from 'uqr'
import client from '@/lib/api/client'
import {
  PROBLEM_ENROLLMENT_EXPIRED,
  PROBLEM_INVALID_CODE,
  PROBLEM_INVALID_PASSWORD,
  PROBLEM_PENDING_SESSION_INVALID,
  PROBLEM_RECENT_SIGN_IN_REQUIRED,
  problemDetail,
  problemType,
} from '@/lib/api/problems'
import type { MfaMethod } from '@/stores/auth'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useCopyText } from '@/composables/useCopyText'
import PasswordConfirmDialog from '@/components/account/PasswordConfirmDialog.vue'

const props = defineProps<{
  enrolledMethods: string[]
  // Whether to ask for the current password: a signed-in user who has one must give it, one
  // who enrolls as a step of signing in has just done so.
  requirePassword?: boolean
}>()
const emit = defineEmits<{
  enrolled: [recoveryCodes: string[]]
  'session-expired': []
  'recent-sign-in-required': []
}>()

const METHOD_LABELS: Record<MfaMethod, string> = {
  totp: 'Authenticator app',
  email_otp: 'Email codes',
}

const availableMethods = computed(() =>
  (['totp', 'email_otp'] as const).filter((m) => !props.enrolledMethods.includes(m)),
)

const method = ref<MfaMethod | null>(null)
const passwordNeededFor = ref<MfaMethod | null>(null)
const qrDataUrl = ref('')
const secret = ref('')
const showSecret = ref(false)
const code = ref('')
const error = ref('')
const busy = ref(false)
const { copyState, copyText } = useCopyText()

// Reports a failed call: a rejected sign-in session, or one that began too long
// ago, goes to the parent, anything else is shown inline.
function fail(err: unknown, fallback: string) {
  const type = problemType(err)
  if (type === PROBLEM_PENDING_SESSION_INVALID) {
    passwordNeededFor.value = null
    emit('session-expired')
    return
  }
  if (type === PROBLEM_RECENT_SIGN_IN_REQUIRED) {
    emit('recent-sign-in-required')
    return
  }
  if (type === PROBLEM_INVALID_CODE) error.value = 'That code is not correct. Try again.'
  else if (type === PROBLEM_INVALID_PASSWORD) error.value = 'Your password is not correct.'
  else error.value = problemDetail(err, fallback)
}

async function setupTotp(password?: string) {
  const { data, error: err } = await client.POST('/auth/mfa/totp/setup', { body: { current_password: password } })
  if (err || !data) {
    fail(err, 'Could not start authenticator setup')
    return false
  }
  qrDataUrl.value = `data:image/svg+xml,${encodeURIComponent(renderSVG(data.qr_code_uri))}`
  secret.value = data.secret
  copyState.value = 'none'
  showSecret.value = false
  return true
}

async function choose(next: MfaMethod) {
  error.value = ''
  if (props.requirePassword) {
    passwordNeededFor.value = next
    return
  }
  await start(next)
}

function cancelPassword() {
  if (busy.value) return
  passwordNeededFor.value = null
  error.value = ''
}

async function start(next: MfaMethod, password?: string) {
  busy.value = true
  error.value = ''
  code.value = ''
  let started: boolean
  if (next === 'totp') {
    started = await setupTotp(password)
  } else {
    const { error: err } = await client.POST('/auth/mfa/email-otp/setup', { body: { current_password: password } })
    started = !err
    if (err) fail(err, 'Could not send a verification code')
  }
  busy.value = false
  if (!started) return
  passwordNeededFor.value = null
  method.value = next
  // The button that had focus is gone, whether or not the password dialog came between.
  await nextTick()
  document.getElementById('enroll-code')?.focus()
}

async function confirm() {
  const value = code.value.trim()
  if (!value || busy.value || !method.value) return
  busy.value = true
  error.value = ''
  const path = method.value === 'totp' ? '/auth/mfa/totp/confirm' : '/auth/mfa/email-otp/confirm'
  const { data, error: err } = await client.POST(path, { body: { code: value } })
  if (err) {
    if (problemType(err) === PROBLEM_ENROLLMENT_EXPIRED) {
      code.value = ''
      if (props.requirePassword) {
        method.value = null
        error.value = 'Setup timed out and the QR code no longer works. Choose a method to start again.'
      } else if (await setupTotp()) {
        error.value = 'Setup timed out and the previous QR code no longer works. Scan this new code.'
      }
    } else {
      fail(err, 'Could not confirm the code')
    }
    busy.value = false
    return
  }
  busy.value = false
  emit('enrolled', data?.recovery_codes ?? [])
}
</script>

<template>
  <div class="space-y-4">
    <div v-if="!method" class="grid gap-2" role="group" aria-label="Two-factor method">
      <Button
        v-for="m in availableMethods"
        :key="m"
        type="button"
        variant="outline"
        class="justify-start"
        :disabled="busy"
        :data-testid="`enroll-${m}`"
        @click="choose(m)"
      >
        {{ METHOD_LABELS[m] }}{{ m === 'totp' ? ' (recommended)' : '' }}
      </Button>
    </div>

    <template v-else>
      <div v-if="method === 'totp'" class="space-y-3">
        <p class="text-sm text-muted-foreground">Scan this QR code with your authenticator app.</p>
        <img
          :src="qrDataUrl"
          alt="QR code for your authenticator app"
          data-testid="totp-qr"
          class="mx-auto size-48 rounded-md bg-white p-2"
        />
        <div class="text-sm">
          <button
            type="button"
            class="text-muted-foreground underline underline-offset-4 hover:text-primary"
            data-testid="show-totp-secret"
            :aria-expanded="showSecret"
            @click="showSecret = !showSecret"
          >
            Can't scan? Show secret key
          </button>
          <div v-if="showSecret" class="mt-2 flex items-center gap-2">
            <code class="break-all rounded bg-muted px-2 py-1 font-mono text-xs">{{ secret }}</code>
            <Button
              type="button"
              size="sm"
              variant="outline"
              data-testid="copy-totp-secret"
              @click="copyText(secret)"
            >
              {{ copyState === 'copied' ? 'Copied' : 'Copy' }}
            </Button>
          </div>
          <p
            v-if="showSecret && copyState === 'failed'"
            class="mt-2 text-destructive"
            role="alert"
            data-testid="copy-failed"
          >
            The key could not be copied. Select it above and copy it yourself.
          </p>
        </div>
      </div>
      <p v-else class="text-sm text-muted-foreground">
        We sent a 6-digit code to your email address.
      </p>

      <form class="space-y-3" @submit.prevent="confirm">
        <div class="space-y-2">
          <Label for="enroll-code">Verification code</Label>
          <Input
            id="enroll-code"
            v-model="code"
            inputmode="numeric"
            autocomplete="one-time-code"
            placeholder="123456"
            required
            :aria-invalid="!!error || undefined"
            :aria-describedby="error ? 'enroll-error' : undefined"
          />
        </div>
        <Button type="submit" class="w-full" :disabled="busy">
          {{ busy ? 'Checking...' : 'Confirm' }}
        </Button>
      </form>
    </template>

    <div aria-live="polite">
      <p v-if="error && !passwordNeededFor" id="enroll-error" class="text-sm text-destructive" role="alert">{{ error }}</p>
    </div>

    <PasswordConfirmDialog
      v-if="props.requirePassword"
      :open="passwordNeededFor !== null"
      :title="passwordNeededFor ? `Add ${METHOD_LABELS[passwordNeededFor]}` : ''"
      description="Enter your current password to add this method."
      confirm-label="Continue"
      :busy="busy"
      :error="error"
      @update:open="(open) => { if (!open) cancelPassword() }"
      @confirm="(password) => { if (passwordNeededFor) start(passwordNeededFor, password) }"
    />
  </div>
</template>
