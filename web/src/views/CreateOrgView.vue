<!-- ABOUTME: Create organization page -- shown when an authenticated user has no orgs. -->
<!-- ABOUTME: Posts to the /orgs endpoint via typed API client. -->

<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { maybeCreated } from '@/lib/api/problems'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const router = useRouter()
const auth = useAuthStore()

const orgName = ref('')

const { saving, summary: error, save } = useFormSave({
  locations: {},
  fallback: 'Failed to create organization',
  // Names are not unique, so the server would create a second one.
  unconfirmed: () => {
    void auth.fetchMe().catch(() => false)
    return `${maybeCreated('organization', 'in the organization menu')} Another try would create a second one.`
  },
})
const { release } = useUnsavedChanges(() => orgName.value.trim() !== '')

async function onSubmit() {
  const org = await save(async () => {
    const result = await client.POST('/orgs', { body: { name: orgName.value } })
    // Refresh user session to pick up the org membership. Until then a second submit must wait.
    if (result.response.ok) await auth.fetchMe().catch(() => false)
    return result
  })
  if (!org) return
  release()
  auth.setActiveOrg(org.org_id)
  router.push('/cves')
}
</script>

<template>
  <Card class="mx-auto max-w-md">
    <CardHeader class="text-center">
      <CardTitle class="text-xl">Create your organization</CardTitle>
    </CardHeader>
    <CardContent>
      <form class="space-y-4" @submit.prevent="onSubmit">
        <div class="space-y-2">
          <Label for="org-name">Organization name</Label>
          <Input
            id="org-name"
            v-model="orgName"
            type="text"
            data-testid="org-name"
            placeholder="My Organization"
            required
            autocomplete="organization"
          />
        </div>

        <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>

        <Button type="submit" class="w-full" :disabled="saving">
          {{ saving ? 'Creating...' : 'Create Organization' }}
        </Button>
      </form>
    </CardContent>
  </Card>
</template>
