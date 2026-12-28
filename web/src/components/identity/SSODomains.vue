<!-- ABOUTME: Edits the email domains of a single sign-on connection, replaced as a whole, and shows each one's proof of ownership. -->
<!-- ABOUTME: Asks before it removes a domain, since its verification is lost and another organization can then verify it. -->

<script setup lang="ts">
import { ref, useTemplateRef } from 'vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import FormFooter from '@/components/identity/FormFooter.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import SSODomainStatus from '@/components/identity/SSODomainStatus.vue'
import { Textarea } from '@/components/ui/textarea'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'

type Domain = components['schemas']['SsoDomain']

const props = defineProps<{ orgId: string; domains: Domain[] }>()

const emit = defineEmits<{
  saved: [domains: Domain[]]
  /** The connection is gone. */
  outdated: []
  /** A listed domain is no longer saved; the connection may be gone too. */
  domainGone: []
}>()

const form = useTemplateRef<HTMLFormElement>('form')
const { saving, errors, summary, outcome, show, save, focusError, refusal } = useFormSave<'domains'>({
  form,
  locations: { 'body.domains': 'domains' },
  fallback: 'Could not save the domains. Please try again.',
  outdated: () => emit('outdated'),
})

const names = (domains: Domain[]) => domains.map(({ domain }) => domain)

const text = ref(names(props.domains).join('\n'))
const removed = ref<string[]>([])
const confirming = ref(false)

const typedDomains = () => [...new Set(text.value.toLowerCase().split(/[\s,]+/).filter(Boolean))]

useUnsavedChanges(() => {
  const domains = typedDomains()
  return domains.length !== props.domains.length || props.domains.some(({ domain }) => !domains.includes(domain))
})

async function send(): Promise<boolean> {
  const params = { path: { org_id: props.orgId } }
  const body = { domains: typedDomains() }
  const saved = await save(() => client.PUT('/orgs/{org_id}/sso/domains', { params, body }))
  if (!saved) return false
  text.value = names(saved.domains).join('\n')
  emit('saved', saved.domains)
  return true
}

function onVerified(verified: Domain) {
  emit(
    'saved',
    props.domains.map((domain) => (domain.domain === verified.domain ? verified : domain)),
  )
}

async function sendRemoval(): Promise<string | null> {
  return (await send()) ? null : refusal()
}

async function submit() {
  if (saving.value) return
  const domains = typedDomains()
  removed.value = names(props.domains).filter((domain) => !domains.includes(domain))
  if (removed.value.length === 0 && domains.length === props.domains.length) {
    show({}, '', 'No changes to save.')
    return
  }
  if (removed.value.length > 0) {
    confirming.value = true
    return
  }
  if (!(await send())) await focusError()
}
</script>

<template>
  <SettingsSection
    title="Email domains"
    description="The API finds this connection from an email address in one of these domains, once you have verified that the domain is yours. The login page does not use them."
  >
    <form ref="form" novalidate data-testid="sso-domains-form" @submit.prevent="submit">
      <fieldset :disabled="saving" class="space-y-5">
        <SettingsField
          v-slot="field"
          label="Domains"
          testid="sso-domains"
          hint="One per line, such as example.com. List and verify each subdomain that has addresses on its own."
          :error="errors.domains"
        >
          <Textarea
            v-bind="field"
            v-model="text"
            rows="4"
            autocomplete="off"
            spellcheck="false"
            autocapitalize="off"
          />
        </SettingsField>
        <FormFooter
          testid="sso-domains"
          label="Save domains"
          :saving="saving"
          :error="summary"
          :outcome="outcome"
        />
      </fieldset>
    </form>

    <ul v-if="domains.length > 0" class="divide-y" data-testid="sso-domain-list">
      <SSODomainStatus
        v-for="domain in domains"
        :key="domain.domain"
        :org-id="orgId"
        :domain="domain"
        @verified="onVerified"
        @gone="emit('domainGone')"
      />
    </ul>

    <ConfirmDialog
      v-model:open="confirming"
      title="Remove email domains?"
      :description="`Addresses at ${removed.join(', ')} no longer lead to this connection, and another organization can verify the domain. If you add it again, you have to verify it again.`"
      confirm-label="Remove"
      pending-label="Removing..."
      :action="sendRemoval"
    />
  </SettingsSection>
</template>
