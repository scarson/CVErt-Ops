<!-- ABOUTME: Site admin system page — read-only cards for config, doctor results, and version info. -->
<!-- ABOUTME: Each card loads from its own admin endpoint and shows its own error. -->

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Loader2, RefreshCcw } from 'lucide-vue-next'

interface VersionInfo {
  version: string
  commit: string
  build_time: string
  go_version: string
}

interface DoctorCheck {
  name: string
  status: string
  message: string
}

interface DoctorResult {
  status: string
  checks: DoctorCheck[]
}

const version = ref<VersionInfo | null>(null)
const doctor = ref<DoctorResult | null>(null)
const config = ref<Record<string, unknown> | null>(null)
// Why a part that is null could not be loaded.
const versionError = ref('')
const doctorError = ref('')
const configError = ref('')
const loading = ref(true)
const runningDoctor = ref(false)

// After loading, a part that is null could not be loaded, and its card says so.
async function fetchAll() {
  await Promise.all([fetchVersion(), fetchDoctor(), fetchConfig()])
  loading.value = false
}

async function fetchVersion() {
  const { data, error } = await client.GET('/admin/version').catch(() => ({ data: undefined, error: undefined }))
  version.value = data ?? null
  versionError.value = problemMessage(error, 'The version could not be loaded.')
}

async function fetchConfig() {
  const { data, error } = await client.GET('/admin/config').catch(() => ({ data: undefined, error: undefined }))
  config.value = data ?? null
  configError.value = problemMessage(error, 'The configuration could not be loaded.')
}

function isDoctorResult(body: unknown): body is DoctorResult {
  return typeof body === 'object' && body !== null && 'checks' in body && Array.isArray(body.checks)
}

// The server answers 503 with the results when a check fails, and the client
// reports the body of a 503 as an error. The client also reports a request that
// got no answer as a 503, and a proxy can send its own, so the body decides.
async function fetchDoctor() {
  const fallback = 'The health checks could not be run.'
  try {
    const { data, error, response } = await client.GET('/admin/doctor')
    const body: unknown = response.status === 503 ? error : data
    doctor.value = isDoctorResult(body) ? body : null
    doctorError.value = problemMessage(error, fallback)
  } catch {
    doctor.value = null
    doctorError.value = fallback
  }
}

async function runDoctor() {
  runningDoctor.value = true
  await fetchDoctor()
  runningDoctor.value = false
}

function checkBadgeVariant(status: string): 'default' | 'destructive' | 'secondary' {
  if (status === 'pass' || status === 'ok' || status === 'healthy') return 'default'
  if (status === 'fail' || status === 'error' || status === 'unhealthy') return 'destructive'
  return 'secondary'
}

onMounted(fetchAll)
</script>

<template>
  <div class="space-y-6">
    <div>
      <h1 class="text-2xl font-bold tracking-tight">System</h1>
      <p class="text-muted-foreground">Version, health checks, and runtime configuration</p>
    </div>

    <div aria-live="polite">
      <div v-if="loading" class="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 class="mr-2 size-5 animate-spin" aria-hidden="true" />
        Loading system info...
      </div>

      <div v-else class="space-y-6">
        <!-- Version Card -->
        <Card>
          <CardHeader>
            <CardTitle>Version</CardTitle>
          </CardHeader>
          <CardContent>
            <dl v-if="version" class="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
              <div>
                <dt class="text-muted-foreground">Version</dt>
                <dd class="font-medium">{{ version.version || 'dev' }}</dd>
              </div>
              <div>
                <dt class="text-muted-foreground">Commit</dt>
                <dd class="font-mono text-xs wrap-anywhere">{{ version.commit || 'unknown' }}</dd>
              </div>
              <div>
                <dt class="text-muted-foreground">Build Time</dt>
                <dd>{{ version.build_time || 'unknown' }}</dd>
              </div>
              <div>
                <dt class="text-muted-foreground">Go Version</dt>
                <dd>{{ version.go_version || 'unknown' }}</dd>
              </div>
            </dl>
            <p v-else class="text-sm text-destructive" role="alert">{{ versionError }}</p>
          </CardContent>
        </Card>

        <!-- Doctor Card -->
        <Card>
          <CardHeader class="flex flex-row items-center justify-between space-y-0">
            <CardTitle>Health Checks</CardTitle>
            <Button variant="outline" size="sm" :disabled="runningDoctor" @click="runDoctor">
              <Loader2
                v-if="runningDoctor"
                class="mr-1 size-3 animate-spin"
                aria-hidden="true"
              />
              <RefreshCcw v-else class="mr-1 size-3" aria-hidden="true" />
              Run
            </Button>
          </CardHeader>
          <CardContent>
            <template v-if="doctor">
              <div class="mb-3">
                <Badge :variant="checkBadgeVariant(doctor.status)">
                  {{ doctor.status }}
                </Badge>
              </div>
              <div class="space-y-2">
                <div
                  v-for="check in doctor.checks"
                  :key="check.name"
                  class="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 rounded-md border px-3 py-2 text-sm"
                >
                  <div class="flex items-center gap-2">
                    <Badge :variant="checkBadgeVariant(check.status)" class="text-xs">
                      {{ check.status }}
                    </Badge>
                    <span class="font-medium">{{ check.name }}</span>
                  </div>
                  <span class="min-w-0 wrap-anywhere text-muted-foreground">{{ check.message }}</span>
                </div>
              </div>
            </template>
            <p v-else class="text-sm text-destructive" role="alert">{{ doctorError }}</p>
          </CardContent>
        </Card>

        <!-- Config Card -->
        <Card>
          <CardHeader>
            <CardTitle>Runtime Configuration</CardTitle>
          </CardHeader>
          <CardContent>
            <div v-if="config" class="max-h-96 overflow-auto rounded-md bg-muted p-4">
              <pre class="text-xs">{{ JSON.stringify(config, null, 2) }}</pre>
            </div>
            <p v-else class="text-sm text-destructive" role="alert">{{ configError }}</p>
          </CardContent>
        </Card>
      </div>
    </div>
  </div>
</template>
