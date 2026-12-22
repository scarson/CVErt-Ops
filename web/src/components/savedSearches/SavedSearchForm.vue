<!-- ABOUTME: The form that creates a saved search or edits one: its name, who can see it, and its query. -->
<!-- ABOUTME: An edit sends only what changed, so a query the builder cannot show survives a new name. -->

<script setup lang="ts">
import { computed, nextTick, onScopeDispose, ref, shallowRef, useId, useTemplateRef } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import QueryEditor from '@/components/alertRules/QueryEditor.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFormSave } from '@/composables/useFormSave'
import type { ApiResult } from '@/composables/useOrgResource'
import client from '@/lib/api/client'
import { errorsUnder, isUnconfirmed, problemDetail, type FieldError } from '@/lib/api/problems'
import { sameQuery, type RuleQuery } from '@/lib/alertRules/draft'
import { changeRefusal, storedQuery, type SavedSearch } from '@/lib/savedSearches'
import { useAuthStore } from '@/stores/auth'

// Read once: the page gives the form the search's ID as its key.
const props = defineProps<{ search: SavedSearch | null }>()

const LIST = '/saved-searches'
const FAILED = 'Could not save the search. Please try again.'
const CANNOT_CREATE = 'You cannot create searches in this organization. Your role may have changed.'
const MAYBE_CREATED =
  'No answer came back, so the search may have been created all the same. Look for it in the list before you try again.'
const CHANGED_ELSEWHERE =
  'The conditions of this search were changed elsewhere while you were editing. Nothing was saved. Open the search in another tab to see that change, or save again to replace it with yours.'

const auth = useAuthStore()
const router = useRouter()

const nameId = useId()
const nameErrorId = useId()
const sharedId = useId()
const sharedHintId = useId()
const editor = useTemplateRef('editor')

const stored = props.search && {
  id: props.search.id,
  name: props.search.name,
  isShared: props.search.is_shared,
  isCreator: props.search.is_creator,
  nlQuery: props.search.nl_query,
  query: storedQuery(props.search),
}
const back = stored ? `${LIST}/${stored.id}` : LIST

const name = ref(stored?.name ?? '')
const isShared = ref(stored?.isShared ?? false)
const edited = shallowRef<{ query: RuleQuery | null; blocked: boolean }>({ query: null, blocked: true })

const queryChanged = computed(() => {
  const { query } = edited.value
  return !stored || !query || !sameQuery(query, stored.query)
})
// An admin may stop sharing another member's search, which hides it from the admin too.
const hidesFromCaller = computed(() => stored?.isCreator === false && !isShared.value)

const queryErrors = shallowRef<FieldError[]>([])

const form = useTemplateRef('form')
const {
  saving,
  errors,
  summary: formError,
  show,
  save: sendForm,
} = useFormSave<'name' | 'query'>({
  form,
  locations: {
    'body.name': 'name',
    'body.query_json.conditions': 'query',
    'body.query_json.logic': 'query',
  },
  fallback: FAILED,
  // The only conflict of a saved search is its name.
  conflict: 'name',
})

// The page changes a moment after a save, and Save must not send a second search meanwhile.
const saved = ref(false)
const busy = computed(() => saving.value || saved.value)
let left = false
onScopeDispose(() => (left = true))

// The query on the server when it was loaded, or when the user was told of a change to it.
let seenQuery = stored?.query

const refusedWith = (status: number, detail: string) => ({
  error: { detail },
  response: new Response(null, { status }),
})

async function create(org_id: string): Promise<ApiResult<SavedSearch>> {
  const result = await client.POST('/orgs/{org_id}/saved-searches', {
    params: { path: { org_id } },
    body: { name: name.value, query_json: edited.value.query, is_shared: isShared.value },
  })
  const { error, response } = result
  if (isUnconfirmed(response)) return refusedWith(response.status, MAYBE_CREATED)
  return response.status === 403 && problemDetail(error, '') === 'forbidden' ? refusedWith(403, CANNOT_CREATE) : result
}

async function change(org_id: string, id: string): Promise<ApiResult<SavedSearch>> {
  const params = { path: { org_id, id } }
  const body = {
    ...(name.value !== stored!.name && { name: name.value }),
    ...(queryChanged.value && { query_json: edited.value.query }),
    ...(isShared.value !== stored!.isShared && { is_shared: isShared.value }),
  }
  let result: ApiResult<SavedSearch> | null = null
  if (queryChanged.value) {
    // The API would replace a query changed elsewhere without a word.
    const current = await client.GET('/orgs/{org_id}/saved-searches/{id}', { params })
    if (current.data) {
      const before = seenQuery!
      seenQuery = storedQuery(current.data)
      if (!sameQuery(seenQuery, before) && !sameQuery(seenQuery, edited.value.query!)) {
        return refusedWith(412, CHANGED_ELSEWHERE)
      }
    } else {
      result = current
    }
  }
  result ??= await client.PATCH('/orgs/{org_id}/saved-searches/{id}', { params, body })
  const { error, response } = result
  return response.status === 403 || response.status === 404
    ? refusedWith(response.status, changeRefusal(error, response.status, FAILED))
    : result
}

async function save() {
  if (busy.value) return
  const nameMissing = name.value.trim() === ''
  show(nameMissing ? { name: 'Enter a name.' } : {})
  // An unchanged query is not sent, so its errors do not stop a new name.
  const queryBlocked = queryChanged.value && edited.value.blocked
  if (queryBlocked) await editor.value?.focusFirstError()
  if (nameMissing) document.getElementById(nameId)?.focus()
  if (nameMissing || queryBlocked) return

  if (stored && name.value === stored.name && isShared.value === stored.isShared && !queryChanged.value) {
    void router.push(back)
    return
  }

  queryErrors.value = []
  const org_id = auth.activeOrgId!
  const data = await sendForm(async () => {
    const result = await (stored ? change(org_id, stored.id) : create(org_id))
    queryErrors.value = errorsUnder(result.error, 'body.query_json', ['conditions', 'logic'])
    return result
  })
  if (left) return
  if (data) {
    saved.value = true
    try {
      await router.push(data.is_creator || data.is_shared ? `${LIST}/${data.id}` : LIST)
    } finally {
      saved.value = false
    }
    return
  }
  await nextTick()
  if (errors.value.name) document.getElementById(nameId)?.focus()
  else if (queryErrors.value.length > 0) await editor.value?.focusFirstError()
}
</script>

<template>
  <form ref="form" novalidate class="max-w-4xl" data-testid="search-form" @submit.prevent="save">
    <fieldset :disabled="busy" class="min-w-0 space-y-8">
      <p v-if="stored?.isShared" class="text-sm text-muted-foreground" data-testid="shared-notice">
        {{ stored.isCreator ? 'This search is shared' : 'Another member made this search. It is shared' }}:
        everyone in the organization sees what you change.
      </p>

      <div class="space-y-2">
        <label :for="nameId" class="block text-sm font-medium">Name</label>
        <Input
          :id="nameId"
          v-model="name"
          maxlength="255"
          autocomplete="off"
          data-testid="search-name"
          :aria-invalid="!!errors.name || undefined"
          :aria-describedby="errors.name ? nameErrorId : undefined"
          @update:model-value="errors = {}"
        />
        <p
          v-if="errors.name"
          :id="nameErrorId"
          class="text-sm break-words text-destructive"
          role="alert"
          data-testid="name-error"
        >
          {{ errors.name }}
        </p>
      </div>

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
