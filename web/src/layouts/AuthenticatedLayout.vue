<!-- ABOUTME: Primary layout for all authenticated pages. -->
<!-- ABOUTME: Fixed sidebar on desktop, sheet/drawer on mobile, with main content slot and NVD notice footer. -->

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { Menu } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetContent,
  SheetTitle,
} from '@/components/ui/sheet'
import AppSidebar from '@/components/AppSidebar.vue'
import OrgSuspendedBanner from '@/components/OrgSuspendedBanner.vue'

const route = useRoute()
const mobileOpen = ref(false)

watch(() => route.path, () => {
  mobileOpen.value = false
})
</script>

<template>
  <div class="flex h-dvh overflow-hidden bg-background">
    <a
      href="#main-content"
      class="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-background focus:px-4 focus:py-2 focus:text-foreground focus:shadow-lg"
    >
      Skip to main content
    </a>

    <!-- Desktop sidebar (hidden on small screens) -->
    <div class="hidden md:flex">
      <AppSidebar />
    </div>

    <!-- Mobile sheet trigger + content area -->
    <div class="flex flex-1 flex-col overflow-hidden">
      <!-- Mobile header bar -->
      <header class="flex h-14 items-center border-b px-4 md:hidden">
        <Sheet v-model:open="mobileOpen">
          <Button
            variant="ghost"
            size="icon"
            class="-ml-2"
            @click="mobileOpen = true"
          >
            <Menu class="size-5" aria-hidden="true" />
            <span class="sr-only">Open navigation</span>
          </Button>
          <!-- Its title is enough. The dialog would otherwise refer to a description that is not there. -->
          <SheetContent side="left" class="w-60 p-0" :aria-describedby="undefined">
            <SheetTitle class="sr-only">Navigation</SheetTitle>
            <AppSidebar />
          </SheetContent>
        </Sheet>
        <span class="ml-2 text-sm font-semibold">CVErt Ops</span>
      </header>

      <OrgSuspendedBanner />

      <!-- Main content. Positioned, so that visually hidden text in it scrolls with it and does not lengthen the page. -->
      <main id="main-content" class="relative flex-1 overflow-y-auto p-4 md:p-6">
        <slot />
      </main>

      <!-- Notice the NVD API's terms of use require, in this exact wording (PLAN.md §3.2) -->
      <footer class="border-t px-4 py-2 text-xs text-muted-foreground md:px-6">
        This product uses the NVD API but is not endorsed or certified by the NVD.
      </footer>
    </div>
  </div>
</template>
