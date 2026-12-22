<!-- ABOUTME: A native select element with the styling of the text input. -->
<!-- ABOUTME: Takes its options in the default slot; v-model keeps the type of an option's value. -->

<script setup lang="ts" generic="T extends string | number | boolean">
import type { HTMLAttributes } from "vue"
import { cn } from "@/lib/utils"

const props = defineProps<{ class?: HTMLAttributes["class"] }>()

const modelValue = defineModel<T>()
</script>

<template>
  <select
    v-model="modelValue"
    data-slot="native-select"
    :class="cn(
      'dark:bg-input/30 border-input h-9 w-full min-w-0 rounded-md border bg-transparent px-3 py-1 text-base shadow-xs transition-[color,box-shadow] outline-none disabled:cursor-not-allowed disabled:opacity-50 md:text-sm',
      'focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:ring-[3px]',
      'aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 aria-invalid:border-destructive',
      props.class,
    )"
  >
    <slot />
  </select>
</template>
