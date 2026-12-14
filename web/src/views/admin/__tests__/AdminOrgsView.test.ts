// ABOUTME: Tests for the AdminOrgsView suspend toggle: suspending asks for confirmation first,
// ABOUTME: and unsuspending is sent at once.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'

// vi.mock factories are hoisted above the file's other statements, so what they use is too.
const { mockGet, mockPatch, mockNoteChanged, passthrough } = vi.hoisted(() => ({
  mockGet: vi.fn<(...args: unknown[]) => unknown>(),
  mockPatch: vi.fn<(...args: unknown[]) => unknown>(),
  mockNoteChanged: vi.fn<(orgId: string) => void>(),
  passthrough: { template: '<div><slot /></div>' },
}))

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGet(...args),
    PATCH: (...args: unknown[]) => mockPatch(...args),
  },
  noteOrgSuspensionChanged: (orgId: string) => mockNoteChanged(orgId),
}))

vi.mock('vue-sonner', () => ({
  toast: { success: vi.fn<(m: string) => void>(), error: vi.fn<(m: string) => void>() },
}))

vi.mock('@/components/ui/button', () => ({
  Button: {
    name: 'Button',
    props: ['variant', 'size', 'disabled'],
    emits: ['click'],
    template: '<button :disabled="disabled" @click="$emit(\'click\')"><slot /></button>',
  },
}))

vi.mock('@/components/ui/badge', () => ({
  Badge: { name: 'Badge', props: ['variant'], template: '<span><slot /></span>' },
}))

vi.mock('@/components/ui/table', () => ({
  Table: passthrough,
  TableBody: passthrough,
  TableCell: passthrough,
  TableHead: passthrough,
  TableHeader: passthrough,
  TableRow: passthrough,
}))

vi.mock('@/components/ui/select', () => ({
  Select: passthrough,
  SelectContent: passthrough,
  SelectItem: passthrough,
  SelectTrigger: passthrough,
  SelectValue: { template: '<span />' },
}))

// The dialog renders its content only while open, as the real one does.
vi.mock('@/components/ui/alert-dialog', () => ({
  AlertDialog: { props: ['open'], template: '<div v-if="open" data-testid="dialog"><slot /></div>' },
  AlertDialogContent: passthrough,
  AlertDialogHeader: passthrough,
  AlertDialogFooter: passthrough,
  AlertDialogTitle: passthrough,
  AlertDialogDescription: passthrough,
  AlertDialogCancel: {
    emits: ['click'],
    template: '<button data-testid="dialog-cancel" @click="$emit(\'click\')"><slot /></button>',
  },
}))

vi.mock('lucide-vue-next', () => ({
  Loader2: { template: '<span />' },
}))

import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { makeOrg, makeUser } from '@/__tests__/fixtures'
import type { components } from '@/lib/api/schema'
import AdminOrgsView from '../AdminOrgsView.vue'

type Schemas = components['schemas']

// The org as both the list and the PATCH answer it.
function acme(suspendedAt: string | null): Schemas['AdminOrgRow'] {
  return {
    id: 'org-1',
    name: 'Acme Corp',
    tier: 'free',
    suspended_at: suspendedAt,
    created_at: '2026-01-01T00:00:00Z',
    last_activity_at: null,
    member_count: 1,
  }
}

function listResponse(suspendedAt: string | null) {
  return { data: { items: [acme(suspendedAt)] }, error: undefined }
}

function buttonWithText(wrapper: ReturnType<typeof mount>, text: string) {
  const button = wrapper.findAll('button').find((b) => b.text() === text)
  if (!button) throw new Error(`no button "${text}"`)
  return button
}

describe('AdminOrgsView suspend toggle', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    mockGet.mockReset()
    mockPatch.mockReset()
    mockNoteChanged.mockReset()
  })

  it('asks for confirmation before suspending, and suspends on confirm', async () => {
    mockGet.mockResolvedValue(listResponse(null))
    mockPatch.mockResolvedValue({ data: acme('2026-12-13T00:00:00Z'), error: undefined })
    const wrapper = mount(AdminOrgsView)
    await flushPromises()

    await buttonWithText(wrapper, 'Suspend').trigger('click')
    expect(mockPatch).not.toHaveBeenCalled()
    const dialog = wrapper.get('[data-testid="dialog"]')
    expect(dialog.text()).toContain('Acme Corp')
    expect(dialog.text()).toContain('no notification is sent for them')
    expect(dialog.text()).toContain('held and sent after unsuspend')

    await wrapper.get('[data-testid="confirm-suspend-btn"]').trigger('click')
    await flushPromises()
    expect(mockPatch).toHaveBeenCalledTimes(1)
    expect(mockPatch.mock.calls[0]![1]).toMatchObject({ body: { suspend: true } })
    expect(wrapper.find('[data-testid="dialog"]').exists()).toBe(false)
  })

  it('sends nothing when the confirmation is cancelled', async () => {
    mockGet.mockResolvedValue(listResponse(null))
    const wrapper = mount(AdminOrgsView)
    await flushPromises()

    await buttonWithText(wrapper, 'Suspend').trigger('click')
    await wrapper.get('[data-testid="dialog-cancel"]').trigger('click')
    await flushPromises()
    expect(mockPatch).not.toHaveBeenCalled()
    expect(wrapper.find('[data-testid="dialog"]').exists()).toBe(false)
  })

  it('unsuspends without a confirmation', async () => {
    mockGet.mockResolvedValue(listResponse('2026-12-13T00:00:00Z'))
    mockPatch.mockResolvedValue({ data: acme(null), error: undefined })
    const wrapper = mount(AdminOrgsView)
    await flushPromises()

    await buttonWithText(wrapper, 'Unsuspend').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="dialog"]').exists()).toBe(false)
    expect(mockPatch).toHaveBeenCalledTimes(1)
    expect(mockPatch.mock.calls[0]![1]).toMatchObject({ body: { suspend: false } })
  })

  it('updates the membership of an admin who suspends and unsuspends their own org', async () => {
    const auth = useAuthStore()
    auth.user = makeUser({
      email: 'admin@example.com',
      display_name: 'Admin',
      is_site_admin: true,
      orgs: [makeOrg({ name: 'Acme Corp', role: 'owner' })],
    })
    auth.setActiveOrg('org-1')
    mockGet.mockResolvedValue(listResponse(null))
    mockPatch.mockResolvedValueOnce({ data: acme('2026-12-13T00:00:00Z'), error: undefined })
    const wrapper = mount(AdminOrgsView)
    await flushPromises()

    await buttonWithText(wrapper, 'Suspend').trigger('click')
    await wrapper.get('[data-testid="confirm-suspend-btn"]').trigger('click')
    await flushPromises()
    expect(auth.activeOrg?.suspended).toBe(true)
    // Responses to requests already in flight no longer describe the org.
    expect(mockNoteChanged).toHaveBeenCalledWith('org-1')

    mockPatch.mockResolvedValueOnce({ data: acme(null), error: undefined })
    await buttonWithText(wrapper, 'Unsuspend').trigger('click')
    await flushPromises()
    expect(auth.activeOrg?.suspended).toBe(false)
  })
})
