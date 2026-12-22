<!-- ABOUTME: Edits a list of package ecosystems: pick one, add it, remove those already listed. -->
<!-- ABOUTME: A pick that is not in the list yet says so, since it is not part of the condition. -->

<script setup lang="ts">
import { nextTick, ref, useTemplateRef } from 'vue'
import { Plus, X } from 'lucide-vue-next'
import EcosystemPicker from './EcosystemPicker.vue'
import { Button } from '@/components/ui/button'

defineProps<{ invalid?: boolean; describedby?: string }>()

const items = defineModel<string[]>({ required: true })

const picked = ref('')
const root = useTemplateRef('root')

async function focusPicker() {
  await nextTick()
  root.value?.querySelector('select')?.focus()
}

async function add() {
  if (picked.value === '') return
  if (!items.value.includes(picked.value)) items.value = [...items.value, picked.value]
  picked.value = ''
  await focusPicker()
}

async function remove(index: number) {
  items.value = items.value.filter((_, i) => i !== index)
  await nextTick()
  const buttons = root.value?.querySelectorAll<HTMLElement>('[data-testid="remove-ecosystem"]')
  const next = buttons?.[Math.min(index, buttons.length - 1)]
  if (next) next.focus()
  else await focusPicker()
}
</script>

<template>
  <div ref="root" class="space-y-2">
    <ul v-if="items.length > 0" class="flex flex-wrap gap-2" aria-label="Chosen ecosystems">
      <li
        v-for="(item, index) in items"
        :key="index"
        class="flex max-w-full items-center gap-1 rounded-md border py-0.5 pr-0.5 pl-2 text-sm"
      >
        <span class="min-w-0 break-words">{{ item }}</span>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          class="size-6 shrink-0"
          data-testid="remove-ecosystem"
          :aria-label="`Remove ${item}`"
          @click="remove(index)"
        >
          <X class="size-3.5" aria-hidden="true" />
        </Button>
      </li>
    </ul>
    <EcosystemPicker
      v-model="picked"
      :invalid="invalid"
      :describedby="describedby"
      @keydown.enter.prevent
      @enter="add"
    />
    <div class="flex items-center gap-3">
      <Button
        type="button"
        variant="outline"
        size="sm"
        data-testid="add-ecosystem"
        :disabled="picked === ''"
        @click="add"
      >
        <Plus class="mr-1 size-4" aria-hidden="true" />
        Add to the list
      </Button>
      <p v-if="picked !== ''" class="text-xs text-muted-foreground">Not in the list yet.</p>
    </div>
  </div>
</template>
