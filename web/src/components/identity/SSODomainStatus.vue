<!-- ABOUTME: One email domain of a single sign-on connection: whether it is verified, and the DNS record that proves it. -->
<!-- ABOUTME: Its button asks the server to look the record up. -->

<script setup lang="ts">
import { nextTick, ref, useTemplateRef } from 'vue'
import CopyField from '@/components/CopyField.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import type { components } from '@/lib/api/schema'

type Domain = components['schemas']['SsoDomain']

const props = defineProps<{ orgId: string; domain: Domain }>()

const emit = defineEmits<{
  verified: [domain: Domain]
  /** The connection no longer has the domain, or is gone itself. */
  gone: []
}>()

const LABELS: Record<Domain['status'], string> = {
  verified: 'Verified',
  pending: 'Not verified',
  unchecked: 'Not checked',
}

const row = useTemplateRef<HTMLLIElement>('row')
const verifying = ref(false)
const refusal = ref('')

async function verify() {
  if (verifying.value) return
  verifying.value = true
  refusal.value = ''
  const fallback = 'Could not verify the domain. Please try again.'
  try {
    const { data, error, response } = await client.POST('/orgs/{org_id}/sso/domains/{domain}/verify', {
      params: { path: { org_id: props.orgId, domain: props.domain.domain } },
    })
    if (response.status === 404) {
      emit('gone')
    } else if (data) {
      emit('verified', data)
      // The button is gone with the record. The user may have moved on during the lookup.
      await nextTick()
      if (document.activeElement === document.body) row.value?.focus()
    } else {
      refusal.value = problemMessage(error, fallback)
    }
  } catch {
    refusal.value = fallback
  } finally {
    verifying.value = false
  }
}
</script>

<template>
  <li ref="row" tabindex="-1" class="space-y-3 py-4" :data-testid="`sso-domain-${domain.domain}`">
    <div class="flex flex-wrap items-center gap-2">
      <span class="font-medium break-all">{{ domain.domain }}</span>
      <Badge :variant="domain.status === 'verified' ? 'secondary' : 'outline'">{{ LABELS[domain.status] }}</Badge>
    </div>
    <p v-if="domain.status === 'unchecked'" class="text-sm text-muted-foreground">
      This server does not check who owns email domains.
    </p>
    <template v-if="domain.status === 'pending'">
      <p class="text-sm text-muted-foreground">
        Add this TXT record at your DNS provider, then verify. A new record can take a while to appear. You can delete
        it once the domain is verified.
      </p>
      <CopyField
        :label="`Record name for ${domain.domain}`"
        :value="domain.record_name ?? ''"
        :testid="`sso-domain-${domain.domain}-name`"
      />
      <CopyField
        :label="`Record value for ${domain.domain}`"
        :value="domain.record_value ?? ''"
        :testid="`sso-domain-${domain.domain}-value`"
      />
      <Button
        type="button"
        variant="outline"
        :aria-disabled="verifying"
        :aria-label="`Verify ${domain.domain}`"
        :data-testid="`sso-domain-${domain.domain}-verify`"
        @click="verify"
      >
        {{ verifying ? 'Verifying...' : 'Verify' }}
      </Button>
    </template>
    <p
      v-if="refusal"
      class="text-sm break-words text-destructive"
      role="alert"
      :data-testid="`sso-domain-${domain.domain}-error`"
    >
      {{ refusal }}
    </p>
  </li>
</template>
