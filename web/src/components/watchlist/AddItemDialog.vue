<!-- ABOUTME: Dialog for adding package or CPE items to a watchlist. -->
<!-- ABOUTME: Supports ecosystem selection for packages and CPE prefix input for CPE items. -->

<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
import { problemMessage } from '@/lib/api/problems'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Package, Cpu } from 'lucide-vue-next'

export interface WatchlistItemEntry {
  id: string
  item_type: 'package' | 'cpe' | 'cve'
  ecosystem?: string
  package_name?: string
  namespace?: string
  cpe_normalized?: string
  cve_id?: string
  created_at: string
}

// The ecosystems offered, each with a package named in full: matching compares the whole name,
// including an npm scope or a Maven group ID.
const EXAMPLE_PACKAGES = {
  npm: '@types/node',
  PyPI: 'requests',
  Maven: 'org.apache.logging.log4j:log4j-core',
  Go: 'golang.org/x/crypto',
  'crates.io': 'tokio',
  RubyGems: 'rails',
  NuGet: 'Newtonsoft.Json',
  Hex: 'phoenix',
  Pub: 'http',
  SwiftURL: 'github.com/apple/swift-nio',
  Packagist: 'symfony/http-kernel',
  Debian: 'openssl',
  Ubuntu: 'openssl',
  Alpine: 'openssl',
  'Red Hat': 'openssl',
} as const

type Ecosystem = keyof typeof EXAMPLE_PACKAGES
const ECOSYSTEMS = Object.keys(EXAMPLE_PACKAGES) as Ecosystem[]

// The ecosystems offered whose advisories name source packages, as internal/ecosystem lists them.
const SOURCE_PACKAGE_ECOSYSTEMS: ReadonlySet<string> = new Set<Ecosystem>(['Debian', 'Ubuntu', 'Alpine'])

const props = defineProps<{
  open: boolean
  watchlistId: string
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  added: [item: WatchlistItemEntry]
}>()

const auth = useAuthStore()

const itemType = ref<'package' | 'cpe'>('package')
const ecosystem = ref<Ecosystem | ''>('')
const packageName = ref('')
const cpeNormalized = ref('')
const submitting = ref(false)
const error = ref('')

const packageNamePlaceholder = computed(() =>
  ecosystem.value ? `e.g. ${EXAMPLE_PACKAGES[ecosystem.value]}` : 'Full package name',
)

const packageNameHint = computed(() =>
  SOURCE_PACKAGE_ECOSYSTEMS.has(ecosystem.value)
    ? 'Enter the source package, such as openssl, not the binary libssl3.'
    : 'Enter the full name, with any npm scope or Maven group ID.',
)

const canSubmit = computed(() => {
  if (submitting.value) return false
  if (itemType.value === 'package') {
    return ecosystem.value !== '' && packageName.value.trim() !== ''
  }
  return cpeNormalized.value.trim().toLowerCase().startsWith('cpe:2.3:')
})

function resetForm() {
  itemType.value = 'package'
  ecosystem.value = ''
  packageName.value = ''
  cpeNormalized.value = ''
  error.value = ''
  submitting.value = false
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      resetForm()
    }
  },
)

async function handleAdd() {
  if (!canSubmit.value) return

  submitting.value = true
  error.value = ''

  const body =
    itemType.value === 'package'
      ? {
          item_type: 'package' as const,
          ecosystem: ecosystem.value,
          package_name: packageName.value.trim(),
        }
      : {
          item_type: 'cpe' as const,
          cpe_normalized: cpeNormalized.value.trim(),
        }

  try {
    const { data, error: fetchError } = await client.POST('/orgs/{org_id}/watchlists/{id}/items', {
      params: { path: { org_id: auth.activeOrgId!, id: props.watchlistId } },
      body,
    })

    if (fetchError) {
      error.value = problemMessage(fetchError, 'Failed to add item')
      submitting.value = false
      return
    }

    emit('added', data as WatchlistItemEntry)
    emit('update:open', false)
  } catch {
    error.value = 'Network error. Please try again.'
  } finally {
    submitting.value = false
  }
}

function selectEcosystem(value: string | number | bigint | Record<string, unknown> | null) {
  if (typeof value === 'string') {
    ecosystem.value = value as Ecosystem
  }
}

defineExpose({ selectEcosystem })
</script>

<template>
  <Dialog
    :open="props.open"
    data-testid="add-item-dialog"
    @update:open="submitting || emit('update:open', $event)"
  >
    <DialogContent :show-close-button="true">
      <DialogHeader>
        <DialogTitle>Add Item</DialogTitle>
        <DialogDescription>
          Add a package or CPE prefix to this watchlist.
        </DialogDescription>
      </DialogHeader>

      <div class="space-y-4 py-2">
        <!-- Item type selector -->
        <div class="space-y-2">
          <Label>Item Type</Label>
          <div class="flex gap-2">
            <Button
              data-testid="item-type-package"
              :variant="itemType === 'package' ? 'default' : 'outline'"
              size="sm"
              type="button"
              @click="itemType = 'package'"
            >
              <Package class="mr-1 size-4" aria-hidden="true" />
              Package
            </Button>
            <Button
              data-testid="item-type-cpe"
              :variant="itemType === 'cpe' ? 'default' : 'outline'"
              size="sm"
              type="button"
              @click="itemType = 'cpe'"
            >
              <Cpu class="mr-1 size-4" aria-hidden="true" />
              CPE
            </Button>
          </div>
        </div>

        <!-- Package fields -->
        <template v-if="itemType === 'package'">
          <div class="space-y-2">
            <Label for="add-item-ecosystem">Ecosystem</Label>
            <Select
              :model-value="ecosystem"
              @update:model-value="selectEcosystem"
            >
              <SelectTrigger id="add-item-ecosystem" data-testid="ecosystem-select-trigger">
                <SelectValue placeholder="Select ecosystem..." />
              </SelectTrigger>
              <SelectContent>
                <SelectItem
                  v-for="eco in ECOSYSTEMS"
                  :key="eco"
                  :value="eco"
                  :data-testid="`ecosystem-option-${eco}`"
                >
                  {{ eco }}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div class="space-y-2">
            <Label for="add-item-package-name">Package Name</Label>
            <Input
              id="add-item-package-name"
              v-model="packageName"
              data-testid="package-name-input"
              :placeholder="packageNamePlaceholder"
              :disabled="submitting"
              :aria-invalid="!!error || undefined"
              :aria-describedby="
                error ? 'add-item-package-name-hint add-item-error' : 'add-item-package-name-hint'
              "
            />
            <p id="add-item-package-name-hint" class="text-muted-foreground text-xs">
              {{ packageNameHint }}
            </p>
          </div>
        </template>

        <!-- CPE field -->
        <template v-if="itemType === 'cpe'">
          <div class="space-y-2">
            <Label for="add-item-cpe">CPE prefix</Label>
            <Input
              id="add-item-cpe"
              v-model="cpeNormalized"
              data-testid="cpe-input"
              placeholder="cpe:2.3:a:apache:http_server:"
              :disabled="submitting"
              :aria-invalid="!!error || undefined"
              :aria-describedby="error ? 'add-item-cpe-hint add-item-error' : 'add-item-cpe-hint'"
            />
            <p id="add-item-cpe-hint" class="text-muted-foreground text-xs">
              Must start with "cpe:2.3:". The item matches every CPE that starts with this text; * is not a
              wildcard, so leave out the version to cover every version.
            </p>
          </div>
        </template>

        <p v-if="error" id="add-item-error" class="text-destructive text-sm" role="alert" data-testid="add-item-error">
          {{ error }}
        </p>
      </div>

      <DialogFooter>
        <Button
          variant="outline"
          :disabled="submitting"
          @click="emit('update:open', false)"
        >
          Cancel
        </Button>
        <Button
          data-testid="add-item-btn"
          :disabled="!canSubmit"
          @click="handleAdd"
        >
          {{ submitting ? 'Adding...' : 'Add' }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
