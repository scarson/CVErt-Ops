<!-- ABOUTME: Sets up or edits an organization's single sign-on connection. -->
<!-- ABOUTME: The client secret is write-only: never shown, sent only when typed, and forgotten once saved. -->

<script setup lang="ts">
import { computed, reactive, useTemplateRef } from 'vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import CopyField from '@/components/CopyField.vue'
import FormFooter from '@/components/identity/FormFooter.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Input } from '@/components/ui/input'
import { useFormSave, type FieldErrors } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import { sameOrigin, ssoRedirectUris } from '@/lib/identityUrls'
import { MAX_CLIENT_ID, MAX_CLIENT_SECRET, MAX_URL, isTooLong, tooLongMessage } from '@/lib/textLimits'

type Connection = components['schemas']['SsoResponse']
type Changes = Omit<components['schemas']['PatchSSOBody'], '$schema'>
type Field = 'display_name' | 'issuer_url' | 'client_id' | 'client_secret' | 'scopes'

const props = defineProps<{
  orgId: string
  /** The saved connection, or null to set one up. */
  connection: Connection | null
}>()

const emit = defineEmits<{
  saved: [connection: Connection]
  /** The connection is gone, or the organization has one already. */
  outdated: []
}>()

const DEFAULT_SCOPES = ['openid', 'profile', 'email']

const redirectUris = computed(() => ssoRedirectUris(window.location.origin, props.orgId))

const form = useTemplateRef<HTMLFormElement>('form')
const { saving, errors, summary, outcome, show, passes, save, focusError, refusal } = useFormSave<Field>({
  form,
  locations: {
    'body.display_name': 'display_name',
    'body.issuer_url': 'issuer_url',
    'body.client_id': 'client_id',
    'body.client_secret': 'client_secret',
    'body.scopes': 'scopes',
  },
  fallback: 'Could not save the connection. Please try again.',
  outdated: () => emit('outdated'),
})

function draftOf(connection: Connection | null) {
  return {
    display_name: connection?.display_name ?? '',
    issuer_url: connection?.issuer_url ?? '',
    client_id: connection?.client_id ?? '',
    client_secret: '',
    scopes: (connection?.scopes ?? DEFAULT_SCOPES).join(' '),
    enabled: connection?.enabled ?? false,
  }
}

const draft = reactive(draftOf(props.connection))

useUnsavedChanges(() =>
  props.connection
    ? Object.keys(changesTo(props.connection)).length > 0
    : JSON.stringify(draft) !== JSON.stringify(draftOf(null)),
)

// The server keeps the stored secret only for the scheme, host and port it was saved for.
const issuerMoved = computed(() => {
  const issuer = draft.issuer_url.trim()
  return props.connection !== null && URL.canParse(issuer) && !sameOrigin(issuer, props.connection.issuer_url)
})

const secretHint = computed(() => {
  if (!props.connection) return 'Stored encrypted and never shown again.'
  return issuerMoved.value
    ? 'Needed again, because the issuer has another scheme, host or port.'
    : 'Leave empty to keep the stored secret.'
})

function values() {
  return {
    display_name: draft.display_name.trim(),
    issuer_url: draft.issuer_url.trim(),
    client_id: draft.client_id.trim(),
    scopes: [...new Set(draft.scopes.split(/\s+/).filter(Boolean))],
    enabled: draft.enabled,
  }
}

/** What differs from the saved connection, with the secret only if one was typed. */
function changesTo(connection: Connection): Changes {
  const { display_name, issuer_url, client_id, scopes, enabled } = values()
  return {
    ...(display_name !== connection.display_name && { display_name }),
    ...(issuer_url !== connection.issuer_url && { issuer_url }),
    ...(client_id !== connection.client_id && { client_id }),
    ...(draft.client_secret !== '' && { client_secret: draft.client_secret }),
    ...(scopes.join(' ') !== connection.scopes.join(' ') && { scopes }),
    ...(enabled !== connection.enabled && { enabled }),
  }
}

function secretError(): string | undefined {
  if (draft.client_secret.trim() !== '') return undefined
  if (!props.connection) return 'Enter the client secret.'
  if (issuerMoved.value) return 'Enter the client secret again: the issuer has another scheme, host or port.'
  return draft.client_secret === '' ? undefined : 'The client secret cannot be blank.'
}

/** Messages for the values over a limit of the server, among those that would be sent. */
function lengthErrors(): FieldErrors<Field> {
  const sent = props.connection ? changesTo(props.connection) : { ...values(), client_secret: draft.client_secret }
  const limits = { issuer_url: MAX_URL, client_id: MAX_CLIENT_ID, client_secret: MAX_CLIENT_SECRET }
  const found: FieldErrors<Field> = {}
  for (const [name, limit] of Object.entries(limits) as [keyof typeof limits, number][]) {
    if (isTooLong(sent[name] ?? '', limit)) found[name] = tooLongMessage(limit)
  }
  return found
}

function findErrors(): FieldErrors<Field> {
  const { display_name, issuer_url, client_id, scopes, enabled } = values()
  const scopesChanged = scopes.join(' ') !== props.connection?.scopes.join(' ')
  const secret = secretError()
  return {
    ...lengthErrors(),
    ...(!display_name && { display_name: 'Enter a display name.' }),
    ...(!URL.canParse(issuer_url) && {
      issuer_url: issuer_url
        ? 'Enter the full address, such as https://idp.example.com.'
        : 'Enter the issuer URL.',
    }),
    ...(!client_id && { client_id: 'Enter the client ID.' }),
    ...(secret && { client_secret: secret }),
    // A connection stored without openid can still be disabled.
    ...(!scopes.includes('openid') &&
      (enabled || scopesChanged) && { scopes: 'Include openid: sign-in fails without it.' }),
  }
}

// ── Changes that can lock members out ────────────────────────────────────────

const warning = reactive({ open: false, title: '', description: '', confirmLabel: '', pendingLabel: '' })

/**
 * Asks before a change that can stop the sign-in of an enabled connection, and before a changed
 * issuer. Members can have links from when a disabled connection was enabled.
 */
function warnAbout(changes: Changes): boolean {
  const enabled = props.connection?.enabled ?? false
  const disables = changes.enabled === false
  const changesIssuer = changes.issuer_url !== undefined
  const changesSignIn = [changes.client_id, changes.client_secret, changes.scopes].some(
    (value) => value !== undefined,
  )
  if (!changesIssuer && !(enabled && (disables || changesSignIn))) return false

  const sentences: string[] = []
  if (disables) {
    sentences.push('Members cannot sign in through single sign-on while it is disabled.')
  } else if (enabled) {
    sentences.push('If a value is wrong, members cannot sign in through single sign-on.')
  }
  if (changesIssuer) {
    sentences.push(
      "Changing the issuer removes every member's link to the identity provider. Members cannot use single sign-on until they link their account again.",
    )
  } else if (changes.client_id !== undefined) {
    sentences.push('Members may also have to link their account again.')
  }
  sentences.push(
    `Anyone without another way to sign in, such as a password, ${disables || changesIssuer ? 'is' : 'can be'} locked out. Make sure that you have one.`,
  )
  Object.assign(warning, {
    open: true,
    title: disables ? 'Disable single sign-on?' : 'Change how members sign in?',
    description: sentences.join(' '),
    confirmLabel: disables ? 'Disable' : 'Save changes',
    pendingLabel: disables ? 'Disabling...' : 'Saving...',
  })
  return true
}

async function saveWarnedChanges(): Promise<string | null> {
  // The dialog covers the form, so the draft is what the warning was about.
  if (!props.connection) return null
  return (await patch(changesTo(props.connection))) ? null : refusal()
}

// ── Saving ───────────────────────────────────────────────────────────────────

function accept(connection: Connection) {
  Object.assign(draft, draftOf(connection))
  emit('saved', connection)
}

async function patch(body: Changes): Promise<boolean> {
  const params = { path: { org_id: props.orgId } }
  const connection = await save(() => client.PATCH('/orgs/{org_id}/sso', { params, body }))
  if (connection) accept(connection)
  return connection !== null
}

async function create(): Promise<boolean> {
  const params = { path: { org_id: props.orgId } }
  const body = { ...values(), client_secret: draft.client_secret }
  const connection = await save(() => client.POST('/orgs/{org_id}/sso', { params, body }))
  if (connection) accept(connection)
  return connection !== null
}

async function submit() {
  if (saving.value) return
  if (!passes(findErrors)) return
  if (props.connection) {
    const changes = changesTo(props.connection)
    if (Object.keys(changes).length === 0) {
      show({}, '', 'No changes to save.')
      return
    }
    if (warnAbout(changes)) return
    if (await patch(changes)) return
  } else if (await create()) {
    return
  }
  await focusError()
}
</script>

<template>
  <SettingsSection
    title="Connection"
    description="Register CVErt Ops as an OpenID Connect web application at your identity provider, with both redirect URIs."
  >
    <CopyField label="Redirect URI for sign-in" :value="redirectUris.signIn" testid="sso-redirect-sign-in" />
    <CopyField label="Redirect URI for linking accounts" :value="redirectUris.link" testid="sso-redirect-link" />
    <p class="text-xs text-muted-foreground">
      Register both exactly as shown, without a wildcard. They belong to this organization and stay
      the same if you delete the connection and set it up again. They use the address of this page,
      which must be the same as the server's <code>EXTERNAL_URL</code> setting: the server sends
      that to the identity provider.
    </p>

    <form ref="form" class="border-t pt-6" novalidate data-testid="sso-form" @submit.prevent="submit">
      <fieldset :disabled="saving" class="space-y-5">
        <SettingsField
          v-slot="field"
          label="Display name"
          testid="sso-display-name"
          :error="errors.display_name"
        >
          <Input v-bind="field" v-model="draft.display_name" maxlength="255" autocomplete="off" />
        </SettingsField>
        <SettingsField
          v-slot="field"
          label="Issuer URL"
          testid="sso-issuer-url"
          hint="The https address the identity provider gives as its issuer."
          :error="errors.issuer_url"
        >
          <Input
            v-bind="field"
            v-model="draft.issuer_url"
            type="url"
            placeholder="https://idp.example.com"
            autocomplete="off"
            spellcheck="false"
          />
        </SettingsField>
        <SettingsField v-slot="field" label="Client ID" testid="sso-client-id" :error="errors.client_id">
          <Input
            v-bind="field"
            v-model="draft.client_id"
            autocomplete="off"
            spellcheck="false"
            autocapitalize="off"
          />
        </SettingsField>
        <SettingsField
          v-slot="field"
          label="Client secret"
          testid="sso-client-secret"
          :hint="secretHint"
          :error="errors.client_secret"
        >
          <!-- Not a password of this site: the data attributes tell password managers to leave it. -->
          <Input
            v-bind="field"
            v-model="draft.client_secret"
            type="password"
            autocomplete="new-password"
            data-1p-ignore
            data-bwignore
            data-lpignore="true"
            data-form-type="other"
          />
        </SettingsField>
        <SettingsField
          v-slot="field"
          label="Scopes"
          testid="sso-scopes"
          hint="Separated by spaces. openid is required."
          :error="errors.scopes"
        >
          <Input
            v-bind="field"
            v-model="draft.scopes"
            autocomplete="off"
            spellcheck="false"
            autocapitalize="off"
          />
        </SettingsField>
        <div class="space-y-1">
          <label class="flex items-center gap-2 text-sm font-medium">
            <input
              v-model="draft.enabled"
              type="checkbox"
              class="size-4 shrink-0 accent-primary"
              data-testid="sso-enabled"
              aria-describedby="sso-enabled-hint"
            />
            Enabled
          </label>
          <p id="sso-enabled-hint" class="text-xs text-muted-foreground">
            Members can link their account and sign in through this connection only while it is enabled.
          </p>
        </div>
        <FormFooter
          testid="sso-form"
          :label="connection ? 'Save' : 'Set up single sign-on'"
          :saving="saving"
          :error="summary"
          :outcome="outcome"
        />
      </fieldset>
    </form>

    <ConfirmDialog
      v-model:open="warning.open"
      :title="warning.title"
      :description="warning.description"
      :confirm-label="warning.confirmLabel"
      :pending-label="warning.pendingLabel"
      :action="saveWarnedChanges"
    />
  </SettingsSection>
</template>
