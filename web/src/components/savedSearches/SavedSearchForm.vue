<!-- ABOUTME: The form that creates a saved search or edits one: its name, who can see it, and its query. -->
<!-- ABOUTME: An edit sends only what changed, so a query the builder cannot show survives a new name. -->

<script setup lang="ts">
import { computed, nextTick, onScopeDispose, ref, shallowRef, useId, useTemplateRef } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import QueryEditor from '@/components/alertRules/QueryEditor.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import client from '@/lib/api/client'
import { errorsUnder, problemDetail, splitFieldErrors, type FieldError } from '@/lib/api/problems'
import { sameQuery, type RuleQuery } from '@/lib/alertRules/draft'
import { rememberFocus } from '@/lib/focus'
import { storedQuery, type SavedSearch } from '@/lib/savedSearches'
import { useAuthStore } from '@/stores/auth'

// Read once: the page gives the form the search's ID as its key.
const props = defineProps<{ search: SavedSearch | null }>()

const LIST = '/saved-searches'
const FAILED = 'Could not save the search. Please try again.'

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

const nameError = ref('')
const formError = ref('')
const queryErrors = shallowRef<FieldError[]>([])

const saving = ref(false)
let left = false
onScopeDispose(() => (left = true))

function send(query: RuleQuery | null) {
  const org_id = auth.activeOrgId!
  if (!stored) {
    return client.POST('/orgs/{org_id}/saved-searches', {
      params: { path: { org_id } },
      body: { name: name.value, query_json: query, is_shared: isShared.value },
    })
  }
  return client.PATCH('/orgs/{org_id}/saved-searches/{id}', {
    params: { path: { org_id, id: stored.id } },
    body: {
      ...(name.value !== stored.name && { name: name.value }),
      ...(queryChanged.value && { query_json: query }),
      ...(isShared.value !== stored.isShared && { is_shared: isShared.value }),
    },
  })
}

async function save() {
  if (saving.value) return
  nameError.value = name.value.trim() === '' ? 'Enter a name.' : ''
  // An unchanged query is not sent, so its errors do not stop a new name.
  const queryBlocked = queryChanged.value && edited.value.blocked
  if (queryBlocked) await editor.value?.focusFirstError()
  if (nameError.value) document.getElementById(nameId)?.focus()
  if (nameError.value || queryBlocked) return

  if (stored && name.value === stored.name && isShared.value === stored.isShared && !queryChanged.value) {
    void router.push(back)
    return
  }

  const returnFocus = rememberFocus()
  saving.value = true
  formError.value = ''
  queryErrors.value = []
  try {
    const { data, error, response } = await send(edited.value.query)
    if (left) return
    if (data) {
      void router.push(data.is_creator || data.is_shared ? `${LIST}/${data.id}` : LIST)
      return
    }
    showRefusal(error, response.status)
  } catch {
    if (left) return
    formError.value = FAILED
  }
  saving.value = false
  await nextTick()
  if (nameError.value) document.getElementById(nameId)?.focus()
  else if (queryErrors.value.length > 0) await editor.value?.focusFirstError()
  else await returnFocus()
}

function showRefusal(error: unknown, status: number) {
  // The only conflict of a saved search is its name.
  if (status === 409) {
    nameError.value = problemDetail(error, FAILED)
    return
  }
  const { fields, rest } = splitFieldErrors(
    error,
    { 'body.name': 'name', 'body.query_json.conditions': 'query', 'body.query_json.logic': 'query' },
    FAILED,
  )
  nameError.value = fields.name ?? ''
  formError.value = rest.join('; ')
  queryErrors.value = errorsUnder(error, 'body.query_json', ['conditions', 'logic'])
}
</script>

<template>
  <form novalidate class="max-w-4xl" data-testid="search-form" @submit.prevent="save">
    <fieldset :disabled="saving" class="min-w-0 space-y-8">
      <div class="space-y-2">
        <label :for="nameId" class="block text-sm font-medium">Name</label>
        <Input
          :id="nameId"
          v-model="name"
          maxlength="255"
          autocomplete="off"
          data-testid="search-name"
          :aria-invalid="nameError !== '' || undefined"
          :aria-describedby="nameError ? nameErrorId : undefined"
          @update:model-value="nameError = ''"
        />
        <p
          v-if="nameError"
          :id="nameErrorId"
          class="text-sm break-words text-destructive"
          role="alert"
          data-testid="name-error"
        >
          {{ nameError }}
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
          Everyone can then run it. Only the person who made it and admins can change or delete it.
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
          <Button type="submit" data-testid="save">{{ saving ? 'Saving...' : 'Save' }}</Button>
          <Button as-child variant="ghost">
            <RouterLink :to="back">Cancel</RouterLink>
          </Button>
        </div>
      </div>
    </fieldset>
  </form>
</template>
