<!-- ABOUTME: Create organization page -- shown when an authenticated user has no orgs. -->
<!-- ABOUTME: Posts to the /orgs endpoint via typed API client. -->

<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { useFormSave } from '@/composables/useFormSave'
import type { ApiResult } from '@/composables/useOrgResource'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import type { components } from '@/lib/api/schema'
import { isUnconfirmed } from '@/lib/api/problems'
import { networkErrorResponse } from '@/lib/api/transport'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

type CreatedOrg = components['schemas']['CreateOrgResponseBody']

const router = useRouter()
const auth = useAuthStore()

const orgName = ref('')

const { saving, summary: error, save } = useFormSave({
  locations: {},
  fallback: 'Failed to create organization',
  unconfirmed: () =>
    'No answer came back, so the organization may have been created all the same. Try again: the app looks for it first, and creates it only if it is not there.',
})
const { release } = useUnsavedChanges(() => orgName.value.trim() !== '')

const loadMemberships = () => auth.fetchMe().catch(() => false)

// Names are not unique, so the server makes a second organization of a repeated request. One of
// the name that the user did not have when the page opened is what a lost answer was about.
const earlierIds = new Set(auth.user?.orgs?.map((org) => org.org_id))
let answerLost = false

/** Finds the organization that a request without an answer created. Null when it is not there. */
async function findCreated(name: string): Promise<ApiResult<CreatedOrg> | null> {
  if (!(await loadMemberships())) return { response: networkErrorResponse() }
  const org = auth.user?.orgs?.find((o) => o.name === name && !earlierIds.has(o.org_id))
  return org ? { data: org, response: new Response() } : null
}

async function create(): Promise<ApiResult<CreatedOrg>> {
  const name = orgName.value
  const found = answerLost ? await findCreated(name) : null
  if (found) return found

  const result = await client.POST('/orgs', { body: { name } })
  answerLost = isUnconfirmed(result.response)
  if (answerLost) return (await findCreated(name)) ?? result
  // Loads the membership too. Until then a second submit must wait.
  if (result.data && !(await loadMemberships())) auth.addCreatedOrg(result.data)
  return result
}

async function onSubmit() {
  const org = await save(create)
  if (!org) return
  release()
  auth.setActiveOrg(org.org_id)
  router.push('/cves')
}
</script>

<template>
  <Card class="mx-auto max-w-md">
    <CardHeader class="text-center">
      <h1 class="text-xl leading-none font-semibold">Create your organization</h1>
    </CardHeader>
    <CardContent>
      <form class="space-y-4" @submit.prevent="onSubmit">
        <div class="space-y-2">
          <Label for="org-name">Organization name</Label>
          <Input
            id="org-name"
            v-model="orgName"
            maxlength="255"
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
