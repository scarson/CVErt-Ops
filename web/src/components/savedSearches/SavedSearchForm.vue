<!-- ABOUTME: The form that creates a saved search or edits one: its name, who can see it, and its query. -->
<!-- ABOUTME: An edit sends only what changed, so a query the builder cannot show survives a new name. -->

<script setup lang="ts">
import { computed, ref, useId, useTemplateRef } from 'vue'
import { RouterLink } from 'vue-router'
import QueryEditor from '@/components/alertRules/QueryEditor.vue'
import SettingsField from '@/components/identity/SettingsField.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import type { ApiResult } from '@/composables/useOrgResource'
import { changedElsewhere, refusedWith, useQueryForm } from '@/composables/useQueryForm'
import client from '@/lib/api/client'
import { isUnconfirmed, maybeCreated, problemDetail } from '@/lib/api/problems'
import { changeRefusal, storedQuery, type SavedSearch } from '@/lib/savedSearches'
import { useAuthStore } from '@/stores/auth'

// Read once: the page gives the form the search's ID as its key.
const props = defineProps<{ search: SavedSearch | null }>()

const LIST = '/saved-searches'
const FAILED = 'Could not save the search. Please try again.'
const CANNOT_CREATE = 'You cannot create searches in this organization. Your role may have changed.'

const auth = useAuthStore()

const sharedId = useId()
const sharedHintId = useId()

const stored = props.search && {
  id: props.search.id,
  name: props.search.name,
  isShared: props.search.is_shared,
  isCreator: props.search.is_creator,
  nlQuery: props.search.nl_query,
  query: storedQuery(props.search),
}
const back = stored ? `${LIST}/${stored.id}` : LIST

// As the server is known to have it, which decides whether a save sends it. Undefined while a save
// of it may or may not have been made.
const knownShared = ref<boolean | undefined>(stored?.isShared ?? false)
const isShared = ref(stored?.isShared ?? false)
const sharingChanged = computed(() => isShared.value !== knownShared.value)
// An admin may stop sharing another member's search, which hides it from the admin too.
const hidesFromCaller = computed(() => stored?.isCreator === false && !isShared.value)

const {
  name,
  nameChanged,
  edited,
  queryChanged,
  queryErrors,
  lostParts,
  errors,
  formError,
  busy,
  follow,
  sendChange,
  save,
} = useQueryForm({
  stored,
  form: useTemplateRef('form'),
  editor: useTemplateRef('editor'),
  back,
  queryAt: 'body.query_json',
  fallback: FAILED,
  otherChanges: () => sharingChanged.value,
})

async function create(org_id: string): Promise<ApiResult<SavedSearch>> {
  const result = await client.POST('/orgs/{org_id}/saved-searches', {
    params: { path: { org_id } },
    body: { name: name.value, query_json: edited.value.query, is_shared: isShared.value },
  })
  const { error, response } = result
  if (isUnconfirmed(response)) return refusedWith(maybeCreated('search'))
  return response.status === 403 && problemDetail(error, '') === 'forbidden' ? refusedWith(CANNOT_CREATE) : result
}

function obstacle(current: SavedSearch): string {
  const lost = lostParts({ name: current.name, query: storedQuery(current) })
  return lost.length === 0 ? '' : changedElsewhere(lost, 'search')
}

function followSearch(current: SavedSearch | null) {
  follow(current && { name: current.name, query: storedQuery(current) })
  if (current && !sharingChanged.value) isShared.value = current.is_shared
  if (current || sharingChanged.value) knownShared.value = current?.is_shared
}

async function change(org_id: string, id: string): Promise<ApiResult<SavedSearch>> {
  const params = { path: { org_id, id } }
  const result = await sendChange({
    replaces: queryChanged.value,
    read: () => client.GET('/orgs/{org_id}/saved-searches/{id}', { params }),
    obstacle,
    followRecord: followSearch,
    request: () =>
      client.PATCH('/orgs/{org_id}/saved-searches/{id}', {
        params,
        body: {
          ...(nameChanged.value && { name: name.value }),
          ...(queryChanged.value && { query_json: edited.value.query }),
          ...(sharingChanged.value && { is_shared: isShared.value }),
        },
      }),
  })
  const { error, response } = result
  return response.status === 403 || response.status === 404
    ? refusedWith(changeRefusal(error, response.status, FAILED))
    : result
}

function submit() {
  const org_id = auth.activeOrgId!
  return save(
    () => (stored ? change(org_id, stored.id) : create(org_id)),
    (search) => (search.is_creator || search.is_shared ? `${LIST}/${search.id}` : LIST),
  )
}
</script>

<template>
  <form ref="form" novalidate class="max-w-4xl" data-testid="search-form" @submit.prevent="submit">
    <fieldset :disabled="busy" class="min-w-0 space-y-8">
      <p v-if="stored && knownShared" class="text-sm text-muted-foreground" data-testid="shared-notice">
        {{ stored.isCreator ? 'This search is shared' : 'Another member made this search. It is shared' }}:
        everyone in the organization sees what you change.
      </p>

      <SettingsField v-slot="attributes" label="Name" testid="search-name" :error="errors.name">
        <Input
          v-bind="attributes"
          v-model="name"
          maxlength="255"
          autocomplete="off"
          @update:model-value="errors = { ...errors, name: undefined }"
        />
      </SettingsField>

      <div class="space-y-1 text-sm">
        <div class="flex items-center gap-2">
          <input
            :id="sharedId"
            v-model="isShared"
            type="checkbox"
            class="size-4 shrink-0 accent-primary"
            data-testid="search-shared"
            :aria-describedby="sharedHintId"
          />
          <label :for="sharedId">Share with everyone in the organization</label>
        </div>
        <p :id="sharedHintId" class="text-muted-foreground">
          Everyone can then see it and run it. Only the person who made it and admins can change or delete it.
        </p>
        <div role="status">
          <p v-if="hidesFromCaller" data-testid="unshare-warning">
            Once saved, only the person who made this search can see it. You no longer can.
          </p>
        </div>
      </div>

      <section aria-labelledby="search-form-query-heading" class="space-y-3">
        <h2 id="search-form-query-heading" class="text-lg font-semibold">Conditions</h2>
        <p v-if="stored?.nlQuery" class="text-sm wrap-anywhere text-muted-foreground" data-testid="nl-query">
          Made from this description, which does not change with the conditions: “{{ stored.nlQuery }}”
        </p>
        <QueryEditor
          ref="editor"
          :initial="stored?.query ?? null"
          :submit-errors="queryErrors"
          @change="edited = $event"
        />
      </section>

      <div class="space-y-3">
        <p v-if="formError" class="text-sm break-words text-destructive" role="alert" data-testid="form-error">
          {{ formError }}
        </p>
        <div class="flex flex-wrap gap-2">
          <Button type="submit" data-testid="save">{{ busy ? 'Saving...' : 'Save' }}</Button>
          <Button as-child variant="ghost">
            <RouterLink :to="back">Cancel</RouterLink>
          </Button>
        </div>
      </div>
    </fieldset>
  </form>
</template>
