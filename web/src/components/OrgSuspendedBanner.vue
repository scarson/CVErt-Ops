<!-- ABOUTME: Banner shown above the page while the active organization is suspended. -->
<!-- ABOUTME: Every request in a suspended org is refused, so the page explains why. -->

<script setup lang="ts">
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
</script>

<template>
  <div
    v-if="auth.activeOrg?.suspended"
    role="alert"
    class="border-b border-destructive/30 bg-destructive/10 px-4 py-2 text-sm text-destructive md:px-6"
  >
    {{ auth.activeOrg.name }} is suspended. Its data and settings cannot be viewed or changed, and no
    alerts or reports are sent. Contact your site administrator.
  </div>
</template>
