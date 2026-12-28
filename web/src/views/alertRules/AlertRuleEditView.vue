<!-- ABOUTME: Page for a new alert rule, and for editing one. -->
<!-- ABOUTME: Loads the rule to edit; the form does the rest. -->

<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRouter } from 'vue-router'
import PageState from '@/components/PageState.vue'
import RuleForm from '@/components/alertRules/RuleForm.vue'
import { useOrgResource } from '@/composables/useOrgResource'
import client from '@/lib/api/client'

/** The rule to edit. Without one, the page is for a new rule. */
const props = defineProps<{ id?: string }>()

const LIST = '/alert-rules'
const router = useRouter()

const {
  data: rule,
  status,
  message,
  reload,
} = useOrgResource(
  (orgId, signal) =>
    props.id === undefined
      ? null
      : client.GET('/orgs/{org_id}/alert-rules/{id}', {
          params: { path: { org_id: orgId, id: props.id } },
          signal,
        }),
  {
    fallback: 'Failed to load the alert rule. Please try again.',
    minRole: 'member',
    onOrgChange: () => {
      void router.push(LIST)
    },
  },
)

// The router keeps this page between two rules, and between a rule and a new one.
watch(() => props.id, reload)

const back = computed(() =>
  props.id === undefined
    ? { label: 'Back to alert rules', to: LIST }
    : { label: 'Back to the rule', to: `${LIST}/${props.id}` },
)
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold tracking-tight">{{ id === undefined ? 'New Alert Rule' : 'Edit Alert Rule' }}</h1>

    <PageState
      :status="status"
      :message="message"
      :back="status === 'notFound' ? { label: 'Back to alert rules', to: LIST } : back"
      loading-text="Loading the alert rule..."
      @retry="reload"
    >
      <RuleForm :key="rule?.id ?? 'new'" :rule="rule" />
    </PageState>
  </div>
</template>
