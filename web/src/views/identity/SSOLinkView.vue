<!-- ABOUTME: Page where a member links their account to an identity at an organization's identity provider. -->
<!-- ABOUTME: Says who then can sign in as them, and starts the link only when they confirm it. -->

<script setup lang="ts">
import { computed, nextTick, onMounted, ref, shallowRef, useTemplateRef } from 'vue'
import { useRoute } from 'vue-router'
import { useEventListener } from '@vueuse/core'
import PageState from '@/components/PageState.vue'
import PasswordConfirmDialog from '@/components/account/PasswordConfirmDialog.vue'
import SignInAgain from '@/components/account/SignInAgain.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Button } from '@/components/ui/button'
import { classifyFailure, type ResourceStatus } from '@/composables/useOrgResource'
import client from '@/lib/api/client'
import {
  PROBLEM_INVALID_PASSWORD,
  PROBLEM_RECENT_SIGN_IN_REQUIRED,
  problemMessage,
  problemType,
} from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { isWebAddress } from '@/lib/identityUrls'
import { useAuthStore } from '@/stores/auth'

const props = defineProps<{ orgId: string }>()

const LOAD_FAILED = 'Could not load the single sign-on connection'
const START_FAILED = 'Linking could not be started'

const auth = useAuthStore()
const route = useRoute()

const page = shallowRef<components['schemas']['SsoLinkPageResponse'] | null>(null)
const status = ref<ResourceStatus>('loading')
const message = ref('')

const confirming = ref(false)
const busy = ref(false)
const error = ref('')
const signInTooOld = ref(false)
const signInPanel = useTemplateRef('signInPanel')
const errorText = useTemplateRef('errorText')

const hasPassword = computed(() => auth.user?.has_password === true)

// What the provider's answer led to. Anyone can write the parameter into a link, so success is
// shown only when the server lists a link.
const outcome = computed(() => {
  switch (route.query.outcome) {
    case 'linked':
      return page.value?.links.length ? { failed: false, text: 'Your account is linked.' } : null
    case 'session':
      return {
        failed: true,
        text: 'Your account was not linked: your session changed or was renewed while you were at the identity provider. Link it again.',
      }
    case 'taken':
      return {
        failed: true,
        text: 'Your account was not linked: this identity belongs to another CVErt Ops account.',
      }
    case 'changed':
      return {
        failed: true,
        text: 'Your account was not linked: the identity provider of this connection has changed. Check it below before you link.',
      }
    default:
      return null
  }
})

async function load() {
  status.value = 'loading'
  try {
    const result = await client.GET('/orgs/{org_id}/sso/link', {
      params: { path: { org_id: props.orgId } },
    })
    if (result.data) {
      page.value = result.data
      status.value = 'ready'
      return
    }
    const failure = classifyFailure(result, LOAD_FAILED)
    status.value = failure.status
    message.value =
      failure.status === 'notFound'
        ? 'This organization has no single sign-on connection.'
        : failure.message
  } catch {
    status.value = 'error'
    message.value = LOAD_FAILED
  }
}

onMounted(load)

// The browser's back button can show the page as it was when it left for the provider, busy and
// with the dialog open, instead of loading it.
useEventListener(window, 'pageshow', (event) => {
  if (!event.persisted) return
  busy.value = false
  confirming.value = false
})

function link() {
  error.value = ''
  if (hasPassword.value) confirming.value = true
  else void start()
}

async function start(password?: string) {
  const shown = page.value
  if (!shown || busy.value) return
  busy.value = true
  error.value = ''
  const result = await client.POST('/orgs/{org_id}/sso/link', {
    params: { path: { org_id: props.orgId } },
    body: {
      issuer_url: shown.issuer_url,
      ...(password !== undefined && { current_password: password }),
    },
  })
  if (result.data) {
    // The page stays busy while the browser leaves it.
    if (isWebAddress(result.data.authorization_url)) {
      window.location.href = result.data.authorization_url
      return
    }
    busy.value = false
    error.value = START_FAILED
    return
  }
  busy.value = false
  switch (problemType(result.error)) {
    case PROBLEM_INVALID_PASSWORD:
      error.value = 'Your password is not correct.'
      return
    case PROBLEM_RECENT_SIGN_IN_REQUIRED:
      confirming.value = false
      signInTooOld.value = true
      await nextTick()
      signInPanel.value?.focus()
      return
  }
  if (result.response.status === 409) {
    confirming.value = false
    await load()
    error.value = 'The identity provider has changed. Check it above before you link.'
    await nextTick()
    errorText.value?.focus()
    return
  }
  error.value = problemMessage(result.error, START_FAILED)
}
</script>

<template>
  <div class="max-w-3xl space-y-6">
    <h1 class="text-2xl font-semibold">Link your account for single sign-on</h1>

    <PageState
      :status="status"
      :message="message"
      loading-text="Loading the connection..."
      :back="{ label: 'Go to your account', to: '/settings/account' }"
      @retry="load"
    >
      <div v-if="page" class="space-y-6">
        <p
          v-if="outcome"
          class="rounded-md border p-4 text-sm"
          :class="outcome.failed ? 'border-destructive text-destructive' : ''"
          :role="outcome.failed ? 'alert' : 'status'"
          data-testid="sso-link-outcome"
        >
          {{ outcome.text }}
        </p>

        <SettingsSection title="Where you link to">
          <dl class="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[auto_1fr]">
            <dt class="text-muted-foreground">Your account</dt>
            <dd class="break-words" data-testid="sso-link-user">{{ auth.user?.email }}</dd>
            <dt class="text-muted-foreground">Organization</dt>
            <dd class="break-words" data-testid="sso-link-org">{{ page.org_name }}</dd>
            <dt class="text-muted-foreground">Connection</dt>
            <dd class="break-words">{{ page.display_name }}</dd>
            <dt class="text-muted-foreground">Identity provider</dt>
            <dd class="break-all font-mono" data-testid="sso-link-issuer">{{ page.issuer_url }}</dd>
          </dl>
          <div class="space-y-2 border-t pt-4 text-sm">
            <h3 class="font-medium">Identities you have linked</h3>
            <p v-if="page.links.length === 0" class="text-muted-foreground">None.</p>
            <ul v-else class="space-y-1" data-testid="sso-link-list">
              <li v-for="(linked, i) in page.links" :key="i" class="break-words">
                {{ linked.email || 'An identity without an email address' }}
                <span class="text-muted-foreground">
                  · linked {{ new Date(linked.linked_at).toLocaleDateString() }}
                </span>
              </li>
            </ul>
          </div>
        </SettingsSection>

        <SettingsSection title="What linking gives">
          <ul class="list-disc space-y-2 pl-5 text-sm">
            <li>
              You can sign in to CVErt Ops through this identity provider, without your CVErt Ops
              password.
            </li>
            <li>
              <strong class="font-semibold"
                >Whoever runs this identity provider can sign in as you.</strong
              >
              That gives your whole CVErt Ops account: every organization you belong to, not only
              {{ page.org_name }}.
            </li>
            <li>If you use two-factor authentication, CVErt Ops still asks for it.</li>
          </ul>
          <p class="text-sm">
            Link only if you trust the identity provider with that, and your organization asked you
            to.
          </p>

          <p
            v-if="!page.enabled"
            class="text-sm text-muted-foreground"
            data-testid="sso-link-disabled"
          >
            This connection is disabled, so you cannot link to it now. Ask an owner of the
            organization.
          </p>
          <div
            v-else-if="signInTooOld"
            ref="signInPanel"
            tabindex="-1"
            role="group"
            aria-labelledby="link-sign-in-too-old"
            class="max-w-md space-y-3 rounded-md border p-4 text-sm outline-none"
          >
            <p id="link-sign-in-too-old">
              You signed in more than 10 minutes ago. Sign in again to link your account. If you
              sign in at an address that your organization gave you, open this page again
              afterwards.
            </p>
            <SignInAgain notice="Sign in again to link your account." />
          </div>
          <template v-else>
            <p v-if="!hasPassword" class="text-sm text-muted-foreground">
              You can link within 10 minutes of signing in. After that, sign out and sign in again
              first.
            </p>
            <p
              v-if="error && !confirming"
              ref="errorText"
              tabindex="-1"
              class="text-sm text-destructive outline-none"
              role="alert"
            >
              {{ error }}
            </p>
            <Button data-testid="sso-link-start" :disabled="busy" @click="link"
              >Link my account</Button
            >
          </template>
        </SettingsSection>
      </div>
    </PageState>

    <PasswordConfirmDialog
      :open="confirming"
      title="Link your account"
      :description="`Enter your current password. ${page?.issuer_url ?? ''} will then be able to sign in as ${auth.user?.email ?? 'you'}.`"
      confirm-label="Link my account"
      :busy="busy"
      :error="error"
      @update:open="
        (open) => {
          if (!open) confirming = false
        }
      "
      @confirm="start"
    />
  </div>
</template>
