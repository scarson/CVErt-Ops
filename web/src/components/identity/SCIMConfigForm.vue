<!-- ABOUTME: The owner's form for SCIM provisioning: whether it is enabled, and the default role. -->
<!-- ABOUTME: Sends only the values that differ from the saved configuration. -->

<script setup lang="ts">
import { reactive, watch } from 'vue'
import FormFooter from '@/components/identity/FormFooter.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import { NativeSelect } from '@/components/ui/native-select'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import client from '@/lib/api/client'
import { MAYBE_SAVED } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'

type Config = components['schemas']['ScimConfigResponse']

const props = defineProps<{ orgId: string; config: Config }>()

const emit = defineEmits<{
  saved: [config: Config]
  /** The configuration is gone. */
  outdated: []
  /** No answer came back, so the configuration may have the changes. */
  unconfirmed: []
}>()

const { saving, summary, outcome, show, save } = useFormSave({
  locations: {},
  fallback: 'Could not save the configuration. Please try again.',
  outdated: () => emit('outdated'),
  unconfirmed: () => {
    emit('unconfirmed')
    return MAYBE_SAVED
  },
})

const draft = reactive({ enabled: props.config.enabled, default_role: props.config.default_role })

// What the user did not edit follows a configuration that is loaded again.
watch(
  () => props.config,
  (config, before) => {
    if (draft.enabled === before.enabled) draft.enabled = config.enabled
    if (draft.default_role === before.default_role) draft.default_role = config.default_role
  },
)

/** What differs from the saved configuration. */
function changes() {
  const { enabled, default_role } = draft
  return {
    ...(enabled !== props.config.enabled && { enabled }),
    ...(default_role !== props.config.default_role && { default_role }),
  }
}

useUnsavedChanges(() => Object.keys(changes()).length > 0)

async function submit() {
  const body = changes()
  if (Object.keys(body).length === 0) {
    show({}, '', 'No changes to save.')
    return
  }
  const params = { path: { org_id: props.orgId } }
  const saved = await save(() => client.PATCH('/orgs/{org_id}/sso/scim', { params, body }))
  if (saved) emit('saved', saved)
}
</script>

<template>
  <form novalidate data-testid="scim-form" @submit.prevent="submit">
    <fieldset :disabled="saving" class="space-y-5">
      <div class="space-y-1">
        <label class="flex items-center gap-2 text-sm font-medium">
          <input
            v-model="draft.enabled"
            type="checkbox"
            class="size-4 shrink-0 accent-primary"
            data-testid="scim-enabled"
            aria-describedby="scim-enabled-hint"
          />
          Enabled
        </label>
        <p id="scim-enabled-hint" class="text-xs text-muted-foreground">
          While enabled, the identity provider can add and deactivate members and change their roles.
          While disabled, its requests are refused: people who leave stay active here.
        </p>
      </div>
      <SettingsField
        v-slot="field"
        label="Default role"
        testid="scim-default-role"
        hint="For members whose groups have no mapped role. A change applies to a member when SCIM next sets their role."
      >
        <NativeSelect v-bind="field" v-model="draft.default_role" class="sm:max-w-48">
          <option value="viewer">Viewer</option>
          <option value="member">Member</option>
        </NativeSelect>
      </SettingsField>
      <FormFooter testid="scim-form" label="Save" :saving="saving" :error="summary" :outcome="outcome" />
    </fieldset>
  </form>
</template>
