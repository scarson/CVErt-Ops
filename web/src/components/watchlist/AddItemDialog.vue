<!-- ABOUTME: Dialog for adding package or CPE items to a watchlist. -->
<!-- ABOUTME: Supports ecosystem selection for packages and CPE prefix input for CPE items. -->

<script setup lang="ts">
import { ref, computed, useTemplateRef, watch } from 'vue'
import { useFormSave } from '@/composables/useFormSave'
import { useUnsavedChanges } from '@/composables/useUnsavedChanges'
import { useAuthStore } from '@/stores/auth'
import client from '@/lib/api/client'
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
import { MAX_CPE, MAX_PACKAGE_NAME, MAX_PACKAGE_VERSION, isTooLong, tooLongMessage } from '@/lib/textLimits'

export interface WatchlistItemEntry {
  id: string
  item_type: 'package' | 'cpe' | 'cve'
  ecosystem?: string
  package_name?: string
  version?: string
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

// The ecosystems offered that take a version, as the API lists them for an item's version.
const VERSIONED_ECOSYSTEMS: ReadonlySet<string> = new Set<Ecosystem>([
  'npm',
  'PyPI',
  'Go',
  'Maven',
  'crates.io',
  'RubyGems',
  'NuGet',
  'Hex',
  'Pub',
  'Packagist',
])

const props = defineProps<{
  open: boolean
  watchlistId: string
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  added: [item: WatchlistItemEntry]
  /** No answer came back, so the item may be there. */
  unconfirmed: []
}>()

const auth = useAuthStore()

const itemType = ref<'package' | 'cpe'>('package')
const ecosystem = ref<Ecosystem | ''>('')
const packageName = ref('')
const packageVersion = ref('')
const cpeNormalized = ref('')

const { saving, errors, summary: error, show, passes, save, focusError } = useFormSave({
  form: useTemplateRef<HTMLElement>('fields'),
  locations: { 'body.version': 'version' },
  fallback: 'Failed to add item',
  // The items are listed by ID, a page at a time, so the item can be there and not be on screen.
  unconfirmed: () => {
    emit('unconfirmed')
    return 'No answer came back, so the item may have been added all the same. You can add it again: the watchlist does not take the same item twice.'
  },
})

// What was typed for the other type is kept too.
const { mayClose } = useUnsavedChanges(
  () => props.open && [packageName.value, packageVersion.value, cpeNormalized.value].some((text) => text.trim() !== ''),
)

const packageNamePlaceholder = computed(() =>
  ecosystem.value ? `e.g. ${EXAMPLE_PACKAGES[ecosystem.value]}` : 'Full package name',
)

const packageNameHint = computed(() =>
  SOURCE_PACKAGE_ECOSYSTEMS.has(ecosystem.value)
    ? 'Enter the source package, such as openssl, not the binary libssl3.'
    : 'Enter the full name, with any npm scope or Maven group ID.',
)

const takesVersion = computed(() => VERSIONED_ECOSYSTEMS.has(ecosystem.value))

const canSubmit = computed(() => {
  if (saving.value) return false
  if (itemType.value === 'package') {
    return ecosystem.value !== '' && packageName.value.trim() !== ''
  }
  return cpeNormalized.value.trim().toLowerCase().startsWith('cpe:2.3:')
})

function resetForm() {
  itemType.value = 'package'
  ecosystem.value = ''
  packageName.value = ''
  packageVersion.value = ''
  cpeNormalized.value = ''
  show({})
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      resetForm()
    }
  },
)

/** The version to send. One typed before the ecosystem was changed can be out of sight. */
function sentVersion() {
  return itemType.value === 'package' && takesVersion.value ? packageVersion.value.trim() : ''
}

function findErrors() {
  return isTooLong(sentVersion(), MAX_PACKAGE_VERSION) ? { version: tooLongMessage(MAX_PACKAGE_VERSION) } : {}
}

async function handleAdd() {
  if (!canSubmit.value || !passes(findErrors)) return

  const version = sentVersion()
  const body =
    itemType.value === 'package'
      ? {
          item_type: 'package' as const,
          ecosystem: ecosystem.value,
          package_name: packageName.value.trim(),
          ...(version && { version }),
        }
      : {
          item_type: 'cpe' as const,
          cpe_normalized: cpeNormalized.value.trim(),
        }

  const item = await save(() =>
    client.POST('/orgs/{org_id}/watchlists/{id}/items', {
      params: { path: { org_id: auth.activeOrgId!, id: props.watchlistId } },
      body,
    }),
  )
  if (!item) {
    if (errors.value.version) await focusError()
    return
  }
  emit('added', item)
  emit('update:open', false)
}

async function onUpdateOpen(open: boolean) {
  if (!saving.value && (open || (await mayClose()))) emit('update:open', open)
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
    @update:open="onUpdateOpen"
  >
    <DialogContent :show-close-button="true" class="max-h-[calc(100dvh-2rem)] overflow-y-auto">
      <DialogHeader>
        <DialogTitle>Add Item</DialogTitle>
        <DialogDescription>
          Add a package or CPE prefix to this watchlist.
        </DialogDescription>
      </DialogHeader>

      <div ref="fields" class="space-y-4 py-2">
        <!-- Item type selector -->
        <div class="space-y-2">
          <Label>Item Type</Label>
          <div class="flex gap-2">
            <Button
              data-testid="item-type-package"
              :variant="itemType === 'package' ? 'default' : 'outline'"
              size="sm"
              type="button"
              :disabled="saving"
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
              :disabled="saving"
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
              :disabled="saving"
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
              :maxlength="MAX_PACKAGE_NAME"
              data-testid="package-name-input"
              :placeholder="packageNamePlaceholder"
              :disabled="saving"
              :aria-invalid="!!error || undefined"
              :aria-describedby="
                error ? 'add-item-package-name-hint add-item-error' : 'add-item-package-name-hint'
              "
            />
            <p id="add-item-package-name-hint" class="text-muted-foreground text-xs">
              {{ packageNameHint }}
            </p>
          </div>

          <div v-if="takesVersion" class="space-y-2">
            <Label for="add-item-package-version">Version (optional)</Label>
            <Input
              id="add-item-package-version"
              v-model="packageVersion"
              data-testid="package-version-input"
              :disabled="saving"
              :aria-invalid="!!errors.version || undefined"
              :aria-describedby="
                errors.version
                  ? 'add-item-package-version-hint add-item-package-version-error'
                  : 'add-item-package-version-hint'
              "
            />
            <p
              v-if="errors.version"
              id="add-item-package-version-error"
              class="text-destructive text-sm"
              role="alert"
            >
              {{ errors.version }}
            </p>
            <p id="add-item-package-version-hint" class="text-muted-foreground text-xs">
              The version you use, as {{ ecosystem }} writes it. The item then matches only CVEs that affect it or that
              do not say clearly whether they do. Leave empty to match every version.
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
              :maxlength="MAX_CPE"
              data-testid="cpe-input"
              placeholder="cpe:2.3:a:apache:http_server:"
              :disabled="saving"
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
          data-testid="cancel-add-item"
          :disabled="saving"
          @click="onUpdateOpen(false)"
        >
          Cancel
        </Button>
        <Button
          data-testid="add-item-btn"
          :disabled="!canSubmit"
          @click="handleAdd"
        >
          {{ saving ? 'Adding...' : 'Add' }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
