<!-- ABOUTME: Edits the email domains of a single sign-on connection, replaced as a whole. -->
<!-- ABOUTME: Asks before it removes a domain, since another organization can then claim it. -->

<script setup lang="ts">
import { ref, useTemplateRef } from 'vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import FormFooter from '@/components/identity/FormFooter.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import SettingsSection from '@/components/identity/SettingsSection.vue'
import { Textarea } from '@/components/ui/textarea'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'

const props = defineProps<{ orgId: string; domains: string[] }>()

const emit = defineEmits<{
  saved: [domains: string[]]
  /** The connection is gone. */
  outdated: []
}>()

const form = useTemplateRef<HTMLFormElement>('form')
const { saving, errors, summary, outcome, show, save, focusError, refusal } = useFormSave<'domains'>({
  form,
  locations: { 'body.domains': 'domains' },
  fallback: 'Could not save the domains. Please try again.',
  conflict: 'domains',
  outdated: () => emit('outdated'),
})

const text = ref(props.domains.join('\n'))
const removed = ref<string[]>([])
const confirming = ref(false)

// The server refuses a repeated domain as one that another organization has.
const typedDomains = () => [...new Set(text.value.toLowerCase().split(/[\s,]+/).filter(Boolean))]

useUnsavedChanges(() => {
  const domains = typedDomains()
  return domains.length !== props.domains.length || props.domains.some((domain) => !domains.includes(domain))
})

async function send(): Promise<boolean> {
  const params = { path: { org_id: props.orgId } }
  const body = { domains: typedDomains() }
  const saved = await save(() => client.PUT('/orgs/{org_id}/sso/domains', { params, body }))
  if (!saved) return false
  text.value = saved.domains.join('\n')
  emit('saved', saved.domains)
  return true
}

async function sendRemoval(): Promise<string | null> {
  return (await send()) ? null : refusal()
}

async function submit() {
  if (saving.value) return
  const domains = typedDomains()
  removed.value = props.domains.filter((domain) => !domains.includes(domain))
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
    description="The API finds this connection from an email address in one of these domains. The login page does not use them."
  >
    <form ref="form" novalidate data-testid="sso-domains-form" @submit.prevent="submit">
      <fieldset :disabled="saving" class="space-y-5">
        <SettingsField
          v-slot="field"
          label="Domains"
          testid="sso-domains"
          hint="One per line, such as example.com."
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

    <ConfirmDialog
      v-model:open="confirming"
      title="Remove email domains?"
      :description="`Addresses at ${removed.join(', ')} no longer lead to this connection, and another organization can claim the domain.`"
      confirm-label="Remove"
      pending-label="Removing..."
      :action="sendRemoval"
    />
  </SettingsSection>
</template>
