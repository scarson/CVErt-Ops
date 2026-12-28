<!-- ABOUTME: Picks one package ecosystem, with a release for those that have them, such as Debian:13. -->
<!-- ABOUTME: The model is the value as the rule language writes it, or empty while none is chosen. -->

<script setup lang="ts">
import { computed, useId } from 'vue'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import { fieldSpec } from '@/lib/alertRules/labels'

defineProps<{ invalid?: boolean; describedby?: string }>()

/** Enter in the release, which has nothing of its own to do with it. */
const emit = defineEmits<{ enter: [] }>()

const model = defineModel<string>({ required: true })

const { values, suffixed } = fieldSpec('affected.ecosystem')

const nameId = useId()
const releaseId = useId()

const name = computed({
  get: () => model.value.split(':', 1)[0]!,
  set: (chosen) => (model.value = chosen),
})
const release = computed({
  get: () => model.value.slice(name.value.length + 1),
  set: (typed) => (model.value = typed === '' ? name.value : `${name.value}:${typed}`),
})
</script>

<template>
  <div class="grid gap-3 @md:grid-cols-2">
    <div class="space-y-1">
      <label :for="nameId" class="block text-xs text-muted-foreground">Ecosystem</label>
      <NativeSelect
        :id="nameId"
        v-model="name"
        data-testid="condition-value"
        :aria-invalid="invalid || undefined"
        :aria-describedby="describedby"
      >
        <option value="">Choose...</option>
        <option v-for="value in values" :key="value" :value="value">{{ value }}</option>
      </NativeSelect>
    </div>
    <div v-if="suffixed!.includes(name)" class="space-y-1">
      <label :for="releaseId" class="block text-xs text-muted-foreground">Release (optional)</label>
      <Input
        :id="releaseId"
        v-model="release"
        data-testid="ecosystem-release"
        autocomplete="off"
        spellcheck="false"
        @keydown.enter="emit('enter')"
      />
    </div>
  </div>
</template>
