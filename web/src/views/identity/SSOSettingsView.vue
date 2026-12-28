<!-- ABOUTME: Single sign-on settings of the active organization, for its owner. -->
<!-- ABOUTME: Sets up, edits and deletes the connection, its email domains and the members' addresses. -->

<script setup lang="ts">
import { computed, ref, useTemplateRef } from 'vue'
import { RouterLink } from 'vue-router'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import PageState from '@/components/PageState.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import SSOConnectionForm from '@/components/identity/SSOConnectionForm.vue'
import SSODomains from '@/components/identity/SSODomains.vue'
import SSOLinks from '@/components/identity/SSOLinks.vue'
import { Button } from '@/components/ui/button'
import { useOrgResource } from '@/composables/useOrgResource'
import { usePageNotice } from '@/composables/usePageNotice'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'
import { useAuthStore } from '@/stores/auth'

type Connection = components['schemas']['SsoResponse']

const auth = useAuthStore()
const orgId = computed(() => auth.activeOrgId ?? '')

const heading = useTemplateRef<HTMLHeadingElement>('heading')
const { notice, announce, announceAfter } = usePageNotice(heading)
const deleting = ref(false)
const usedBySCIM = ref(false)

const { data, status, message, reload, refresh } = useOrgResource(
  (org_id, signal) => client.GET('/orgs/{org_id}/sso', { params: { path: { org_id } }, signal }),
  {
    fallback: 'Failed to load single sign-on settings. Please try again.',
    minRole: 'owner',
    onOrgChange: () => {
      deleting.value = false
      void reload()
    },
  },
)

const onOutdated = () =>
  announceAfter(reload, 'This page was out of date. It shows the saved settings now.')

// The connection is still there as a rule, so its forms keep what was typed.
const onDomainGone = () => announceAfter(refresh, 'That domain is no longer saved for this organization.')

function onCreated(connection: Connection) {
  data.value = connection
  status.value = 'ready'
  void announce('Single sign-on is set up.')
}

function onDomainsSaved(domains: Connection['domains']) {
  if (data.value) data.value = { ...data.value, domains }
}

async function deleteConnection(): Promise<string | null> {
  usedBySCIM.value = false
  const { error, response } = await client.DELETE('/orgs/{org_id}/sso', {
    params: { path: { org_id: orgId.value } },
  })
  if (response.ok || response.status === 404) return null
  usedBySCIM.value = response.status === 409
  return problemMessage(error, 'Could not delete the connection. Please try again.')
}
</script>

<template>
  <div class="max-w-3xl space-y-6">
    <div>
      <h1 ref="heading" tabindex="-1" class="text-2xl font-semibold tracking-tight">Single Sign-On</h1>
      <p class="text-sm text-muted-foreground">
        Lets members sign in through your organization's identity provider
      </p>
      <p class="text-sm" role="status" data-testid="page-notice">{{ notice }}</p>
    </div>

    <PageState
      :status="status"
      :message="message"
      loading-text="Loading single sign-on settings..."
      @retry="reload"
    >
      <template #notFound>
        <p class="text-sm">Single sign-on is not set up for this organization.</p>
      </template>
      <div v-if="data" class="space-y-6">
        <SSOConnectionForm :org-id="orgId" :connection="data" @saved="data = $event" @outdated="onOutdated" />
        <SSODomains
          :org-id="orgId"
          :domains="data.domains"
          @saved="onDomainsSaved"
          @outdated="onOutdated"
          @domain-gone="onDomainGone"
        />
        <SSOLinks :org-id="orgId" :connection="data" />
        <SettingsSection
          title="Delete the connection"
          description="Members can no longer sign in through it, and the links to their accounts are lost."
        >
          <Button type="button" variant="destructive" data-testid="sso-delete" @click="deleting = true">
            Delete connection
          </Button>
        </SettingsSection>

        <ConfirmDialog
          v-model:open="deleting"
          title="Delete the single sign-on connection?"
          description="Members cannot sign in through it anymore. Anyone without another way to sign in, such as a password, is locked out. A later connection has another sign-in address, and every member has to link their account again."
          confirm-label="Delete"
          pending-label="Deleting..."
          :phrase="data.display_name"
          :action="deleteConnection"
          @done="announceAfter(reload, 'The connection was deleted.')"
        >
          <template #error="{ message: refusal }">
            {{ refusal }}
            <RouterLink v-if="usedBySCIM" to="/settings/scim" class="underline underline-offset-4">
              Go to SCIM Provisioning
            </RouterLink>
          </template>
        </ConfirmDialog>
      </div>
    </PageState>

    <!-- Beside the page state, whose live region would announce typing in the form. -->
    <SSOConnectionForm
      v-if="status === 'notFound'"
      :org-id="orgId"
      :connection="null"
      @saved="onCreated"
      @outdated="onOutdated"
    />
  </div>
</template>
