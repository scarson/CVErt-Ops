<!-- ABOUTME: SCIM provisioning settings of the active organization: admins read them, the owner changes them. -->
<!-- ABOUTME: The bearer token is held only while its dialog is open, and no later request returns it. -->

<script setup lang="ts">
import { computed, ref, useTemplateRef, watch } from 'vue'
import { RouterLink } from 'vue-router'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import CopyField from '@/components/CopyField.vue'
import OneTimeSecretDialog from '@/components/OneTimeSecretDialog.vue'
import PageState from '@/components/PageState.vue'
import SCIMConfigForm from '@/components/identity/SCIMConfigForm.vue'
import SCIMGroupsTable from '@/components/identity/SCIMGroupsTable.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Button } from '@/components/ui/button'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import { usePageNotice } from '@/composables/usePageNotice'
import client from '@/lib/api/client'
import { isUnconfirmed, problemMessage } from '@/lib/api/problems'
import { rememberFocus } from '@/lib/focus'
import { scimBaseUrl } from '@/lib/identityUrls'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const { atLeast } = useOrgRole()
const orgId = computed(() => auth.activeOrgId ?? '')
const isOwner = computed(() => atLeast('owner'))
const baseUrl = computed(() => scimBaseUrl(window.location.origin, orgId.value))

const heading = useTemplateRef<HTMLHeadingElement>('heading')
const { notice, announceAfter } = usePageNotice(heading)

const token = ref<string | null>(null)
const creating = ref(false)
const createError = ref('')
const needsSSO = ref(false)
const rotating = ref(false)
const deleting = ref(false)

const { data, status, message, reload, refresh } = useOrgResource(
  (org_id, signal) =>
    client.GET('/orgs/{org_id}/sso/scim', { params: { path: { org_id } }, signal }),
  {
    fallback: 'Failed to load SCIM settings. Please try again.',
    minRole: 'admin',
    onOrgChange: () => {
      creating.value = false
      createError.value = ''
      rotating.value = false
      deleting.value = false
      void reload()
    },
  },
)

// Not in onOrgChange, which does not run on sign-out.
watch(orgId, () => {
  token.value = null
})

const onOutdated = () =>
  announceAfter(reload, 'This page was out of date. It shows the saved settings now.')

async function create() {
  if (creating.value) return
  const createdFor = orgId.value
  const returnFocus = rememberFocus()
  creating.value = true
  createError.value = ''
  needsSSO.value = false
  notice.value = ''

  const fallback = 'Could not set up SCIM provisioning. Please try again.'
  try {
    const result = await client.POST('/orgs/{org_id}/sso/scim', {
      params: { path: { org_id: createdFor } },
    })
    if (createdFor !== orgId.value) return
    if (result.data) {
      const { token: created, ...config } = result.data
      // The button goes away, so focus moves to what stays, and returns there from the dialog.
      heading.value?.focus()
      data.value = config
      status.value = 'ready'
      token.value = created ?? null
      return
    }
    if (result.response.status === 409) {
      void announceAfter(
        reload,
        'SCIM provisioning was already set up. If its token was not saved, rotate it.',
      )
      return
    }
    if (isUnconfirmed(result.response)) {
      void announceAfter(
        reload,
        'No answer came back, so SCIM provisioning may have been set up all the same. This page shows what is saved. If it was set up, rotate the token to see one.',
      )
      return
    }
    needsSSO.value = result.response.status === 400
    createError.value = problemMessage(result.error, fallback)
  } catch {
    if (createdFor === orgId.value) createError.value = fallback
  } finally {
    if (createdFor === orgId.value) creating.value = false
    void returnFocus()
  }
}

async function rotate(): Promise<string | null> {
  const rotatedFor = orgId.value
  const result = await client.POST('/orgs/{org_id}/sso/scim/rotate-token', {
    params: { path: { org_id: rotatedFor } },
  })
  if (result.response.status === 404) {
    if (rotatedFor === orgId.value) void onOutdated()
    return null
  }
  if (isUnconfirmed(result.response)) {
    // Shows the prefix of the token that is stored.
    if (rotatedFor === orgId.value) void refresh()
    return 'No answer came back. The token may have been replaced all the same, and the replacement cannot be shown any more. Rotate again to see a token.'
  }
  if (!result.data) {
    return problemMessage(result.error, 'Could not rotate the token. Please try again.')
  }
  if (rotatedFor === orgId.value && data.value) {
    data.value = { ...data.value, token_prefix: result.data.token_prefix }
    token.value = result.data.token
  }
  return null
}

async function deleteConfig(): Promise<string | null> {
  const { error, response } = await client.DELETE('/orgs/{org_id}/sso/scim', {
    params: { path: { org_id: orgId.value } },
  })
  return response.ok
    ? null
    : problemMessage(error, 'Could not delete the configuration. Please try again.')
}
</script>

<template>
  <div class="mx-auto max-w-3xl space-y-6">
    <div>
      <h1 ref="heading" tabindex="-1" class="text-2xl font-semibold tracking-tight">SCIM Provisioning</h1>
      <p class="text-sm text-muted-foreground">
        Lets your identity provider add, update and deactivate members and set their roles
      </p>
      <p class="text-sm" role="status" data-testid="page-notice">{{ notice }}</p>
    </div>

    <PageState
      :status="status"
      :message="message"
      loading-text="Loading SCIM settings..."
      @retry="reload"
    >
      <template #notFound>
        <p class="text-sm">
          SCIM provisioning is not set up for this organization.
          <template v-if="!isOwner">An owner can set it up.</template>
        </p>
      </template>
      <div v-if="data" class="space-y-6">
        <SettingsSection
          title="Provisioning"
          description="Enter the base URL and the token at your identity provider."
        >
          <CopyField label="SCIM base URL" :value="baseUrl" testid="scim-base-url" />
          <p class="text-xs text-muted-foreground">
            This uses the address of this page. Your identity provider must be able to reach it.
          </p>
          <p class="text-sm" data-testid="scim-token-prefix">
            The token starts with <code class="break-all">{{ data.token_prefix }}</code>. It was shown once
            and cannot be read again.
          </p>
          <p class="text-sm text-muted-foreground">
            SCIM finds existing members by email address. An account that SCIM creates has no password and
            no link for single sign-on, so its holder cannot sign in yet.
          </p>
          <div class="border-t pt-6">
            <SCIMConfigForm
              v-if="isOwner"
              :org-id="orgId"
              :config="data"
              @saved="data = $event"
              @outdated="onOutdated"
              @unconfirmed="refresh"
            />
            <dl v-else class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
              <dt class="text-muted-foreground">Enabled</dt>
              <dd data-testid="scim-enabled-value">{{ data.enabled ? 'Yes' : 'No' }}</dd>
              <dt class="text-muted-foreground">Default role</dt>
              <dd data-testid="scim-default-role-value">
                {{ data.default_role === 'member' ? 'Member' : 'Viewer' }}
              </dd>
            </dl>
          </div>
        </SettingsSection>

        <SCIMGroupsTable :org-id="orgId" />

        <SettingsSection
          v-if="isOwner"
          title="Token and configuration"
          description="Rotate the token if it was lost or seen by someone else. Delete the configuration to stop using SCIM."
        >
          <div class="flex flex-wrap gap-3">
            <Button type="button" variant="outline" data-testid="scim-rotate" @click="rotating = true">
              Rotate token
            </Button>
            <Button type="button" variant="destructive" data-testid="scim-delete" @click="deleting = true">
              Delete configuration
            </Button>
          </div>
        </SettingsSection>
      </div>
    </PageState>

    <!-- Beside the page state, whose live region would announce every change here. -->
    <div v-if="status === 'notFound' && isOwner" class="space-y-3">
      <p class="text-sm text-muted-foreground">
        This creates a token for your identity provider. Provisioning stays disabled until you enable it.
      </p>
      <Button type="button" data-testid="scim-create" :disabled="creating" @click="create">
        {{ creating ? 'Setting up...' : 'Set up SCIM provisioning' }}
      </Button>
      <p v-if="createError" class="text-sm text-destructive" role="alert" data-testid="scim-create-error">
        {{ createError }}
        <RouterLink v-if="needsSSO" to="/settings/sso" class="block w-fit underline underline-offset-4">
          Go to Single Sign-On
        </RouterLink>
      </p>
    </div>

    <ConfirmDialog
      v-model:open="rotating"
      title="Rotate the SCIM token?"
      description="The present token stops working at once. Provisioning fails until your identity provider has the replacement."
      confirm-label="Rotate"
      pending-label="Rotating..."
      :action="rotate"
    />
    <ConfirmDialog
      v-model:open="deleting"
      title="Delete the SCIM configuration?"
      description="Provisioning stops: people who leave your organization stay active here until you remove them. Members keep their present roles."
      confirm-label="Delete"
      pending-label="Deleting..."
      :phrase="auth.activeOrg?.name"
      :action="deleteConfig"
      @done="announceAfter(reload, 'The SCIM configuration was deleted.')"
    />
    <!-- Opens once the confirmation is closed, so that the two dialogs do not overlap. -->
    <OneTimeSecretDialog
      :secret="rotating ? null : token"
      title="SCIM token"
      description="Enter it at your identity provider as the bearer token. If you lose it, rotate the token."
      label="Token"
      @close="token = null"
    />
  </div>
</template>
