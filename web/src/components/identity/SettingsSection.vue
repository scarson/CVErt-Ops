<!-- ABOUTME: A titled card of a settings page. -->
<!-- ABOUTME: Its title is a second-level heading, directly under the heading of the page. -->

<script setup lang="ts">
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card'

defineProps<{ title: string; description?: string }>()
</script>

<template>
  <Card>
    <CardHeader>
      <h2 class="leading-none font-semibold">{{ title }}</h2>
      <CardDescription v-if="description">{{ description }}</CardDescription>
    </CardHeader>
    <CardContent class="space-y-4">
      <slot />
    </CardContent>
  </Card>
</template>
