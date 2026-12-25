<!-- ABOUTME: The organization's scheduled reports, each with its schedule and its next run. -->
<!-- ABOUTME: Members can create one, which opens its page, where its channels are added. -->

<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { Plus } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'
import PageState from '@/components/PageState.vue'
import ReportFormDialog from '@/components/reports/ReportFormDialog.vue'
import ReportStatusBadge from '@/components/reports/ReportStatusBadge.vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useOrgResource } from '@/composables/useOrgResource'
import { useOrgRole } from '@/composables/useOrgRole'
import client from '@/lib/api/client'
import { nextRunText, scheduleText, type Report } from '@/lib/reports'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const router = useRouter()
const { atLeast } = useOrgRole()

const createOpen = ref(false)

const { data, status, message, stale, reload, refresh } = useOrgResource(
  (orgId, signal) =>
    client.GET('/orgs/{org_id}/reports', { params: { path: { org_id: orgId } }, signal }),
  {
    fallback: 'Failed to load reports. Please try again.',
    onOrgChange: () => {
      createOpen.value = false
      void reload()
    },
  },
)

const reports = computed(() => data.value?.items ?? [])
const canCreate = computed(() => status.value === 'ready' && atLeast('member'))

function onCreated(report: Report) {
  createOpen.value = false
  void router.push(`/reports/${report.id}`)
}
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">Reports</h1>
        <p class="text-sm text-muted-foreground">Digests of new and changed CVEs, sent on a schedule</p>
      </div>
      <Button v-if="canCreate" data-testid="new-report" @click="createOpen = true">
        <Plus class="mr-2 size-4" aria-hidden="true" />
        New report
      </Button>
    </div>

    <PageState
      :status="status"
      :message="message"
      :stale="stale"
      loading-text="Loading reports..."
      :empty="reports.length === 0"
      @retry="reload"
    >
      <template #empty>
        <EmptyState
          title="No reports yet"
          :description="
            canCreate
              ? 'A report sends a daily or weekly digest of new and changed CVEs to your notification channels.'
              : 'A report sends a daily or weekly digest of new and changed CVEs. A member of this organization can create one.'
          "
        />
      </template>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Schedule</TableHead>
            <TableHead>Next run</TableHead>
            <TableHead>Status</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="report in reports" :key="report.id">
            <TableCell class="max-w-44 min-w-32 font-medium break-words whitespace-normal sm:max-w-xs">
              <RouterLink
                :to="`/reports/${report.id}`"
                class="underline underline-offset-4 hover:text-foreground"
              >
                {{ report.name }}
              </RouterLink>
              <Badge v-if="report.last_failure" variant="destructive" class="mt-1 flex">Run failed</Badge>
            </TableCell>
            <TableCell>{{ scheduleText(report) }}</TableCell>
            <TableCell class="text-muted-foreground">{{ nextRunText(report) }}</TableCell>
            <TableCell><ReportStatusBadge :status="report.status" /></TableCell>
          </TableRow>
        </TableBody>
      </Table>
    </PageState>

    <ReportFormDialog
      v-if="auth.activeOrgId"
      :key="auth.activeOrgId"
      v-model:open="createOpen"
      :org-id="auth.activeOrgId"
      @saved="onCreated"
      @outdated="refresh"
    />
  </div>
</template>
