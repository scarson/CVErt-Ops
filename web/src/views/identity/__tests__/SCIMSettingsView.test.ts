// ABOUTME: Tests for the SCIM provisioning settings page.
// ABOUTME: Covers page states, set-up, the token shown once, the configuration, and group mappings.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import {
  bodyText,
  cleanupPortals,
  clickTestId,
  findTestId,
  getInput,
  setInputValue,
} from '@/__tests__/dom'
import {
  makeGroup,
  makeOrg,
  makeSCIMConfig,
  makeSCIMGroup,
  makeUser,
  ok,
  problem,
} from '@/__tests__/fixtures'
import { MAYBE_SAVED, PROBLEM_ORG_SUSPENDED, PROBLEM_TIER_LIMIT } from '@/lib/api/problems'

const mockGET = vi.fn<(...args: unknown[]) => unknown>()
const mockPOST = vi.fn<(...args: unknown[]) => unknown>()
const mockPATCH = vi.fn<(...args: unknown[]) => unknown>()
const mockDELETE = vi.fn<(...args: unknown[]) => unknown>()

vi.mock('@/lib/api/client', () => ({
  default: {
    GET: (...args: unknown[]) => mockGET(...args),
    POST: (...args: unknown[]) => mockPOST(...args),
    PATCH: (...args: unknown[]) => mockPATCH(...args),
    DELETE: (...args: unknown[]) => mockDELETE(...args),
  },
}))

vi.mock('vue-router', async () => ({
  RouterLink: (await import('@/__tests__/stubs')).RouterLinkAnchor,
}))

import SCIMConfigForm from '@/components/identity/SCIMConfigForm.vue'
import SCIMSettingsView from '@/views/identity/SCIMSettingsView.vue'

const PATH = '/orgs/{org_id}/sso/scim'
const GROUPS_PATH = '/orgs/{org_id}/sso/scim/groups'
const ORG_GROUPS_PATH = '/orgs/{org_id}/groups'
const MAPPING_PATH = '/orgs/{org_id}/sso/scim/groups/{id}/mapping'
const TOKEN = 'cvert_scim_0123456789abcdef'
const noAnswer = () => problem(503, undefined, 'Could not reach the server.')
const notConfigured = () => problem(404, undefined, 'no SCIM configuration')

let wrapper: VueWrapper
let answers: Record<string, unknown>

async function mountPage(role = 'owner') {
  const auth = useAuthStore()
  auth.user = makeUser({
    orgs: [makeOrg({ name: 'Acme', role }), makeOrg({ org_id: 'org-2', name: 'Globex', role })],
  })
  auth.setActiveOrg('org-1')
  wrapper = mount(SCIMSettingsView, { attachTo: document.body })
  await flushPromises()
}

const text = (id: string) => findTestId(id)?.textContent?.trim()

async function click(id: string) {
  await clickTestId(id)
  await flushPromises()
}

async function select(id: string, value: string) {
  const element = findTestId(id) as HTMLSelectElement
  element.value = value
  element.dispatchEvent(new Event('change', { bubbles: true }))
  await flushPromises()
}

function optionsOf(id: string) {
  return [...(findTestId(id) as HTMLSelectElement).options].map((o) => o.textContent!.trim())
}

async function closeTokenDialog() {
  await click('secret-saved')
  await click('secret-done')
}

function expectTokenGone() {
  expect(findTestId('one-time-secret')).toBeNull()
  for (const input of document.querySelectorAll('input')) expect(input.value).not.toContain(TOKEN)
  expect(document.body.innerHTML).not.toContain(TOKEN)
  expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(TOKEN)
  expect(JSON.stringify(useAuthStore().$state)).not.toContain(TOKEN)
}

describe('SCIMSettingsView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.resetAllMocks()
    answers = {
      [PATH]: ok(makeSCIMConfig()),
      [GROUPS_PATH]: ok({ items: [makeSCIMGroup()] }),
      [ORG_GROUPS_PATH]: ok({
        items: [makeGroup({ id: 'grp-1', name: 'Engineering' }), makeGroup({ id: 'grp-2', name: 'Security' })],
      }),
    }
    mockGET.mockImplementation(async (path) => answers[path as string])
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  describe('page states', () => {
    it('shows the heading and that it is loading', async () => {
      mockGET.mockReturnValue(new Promise(() => {}))
      await mountPage()

      expect(wrapper.get('h1').text()).toBe('SCIM Provisioning')
      expect(wrapper.text()).toContain('Loading SCIM settings...')
    })

    it('shows a failed load and asks again', async () => {
      answers[PATH] = problem(500, undefined, 'internal error')
      await mountPage()
      expect(wrapper.get('[role="alert"]').text()).toBe('Failed to load SCIM settings. Please try again.')

      answers[PATH] = ok(makeSCIMConfig())
      await click('retry')
      expect(getInput('scim-enabled').checked).toBe(true)
    })

    it('shows the server text of a tier without SCIM', async () => {
      answers[PATH] = problem(403, PROBLEM_TIER_LIMIT, 'SSO requires enterprise tier')
      await mountPage()

      expect(wrapper.text()).toContain('SSO requires enterprise tier')
      expect(findTestId('scim-create')).toBeNull()
    })

    it('shows a suspended organization', async () => {
      answers[PATH] = problem(403, PROBLEM_ORG_SUSPENDED, 'this organization is suspended')
      await mountPage()

      expect(wrapper.text()).toContain('Organization suspended')
      expect(findTestId('scim-create')).toBeNull()
    })

    it.each(['member', 'viewer'])('refuses %s without a request', async (role) => {
      await mountPage(role)

      expect(wrapper.text()).toContain('This page needs the admin role or higher.')
      expect(mockGET).not.toHaveBeenCalled()
    })

    it('loads the settings of the other organization once after a switch', async () => {
      await mountPage()
      mockGET.mockClear()
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()

      expect(mockGET.mock.calls.map(([path, options]) => [path, options])).toEqual(
        [PATH, GROUPS_PATH, ORG_GROUPS_PATH].map((path) => [
          path,
          { params: { path: { org_id: 'org-2' } }, signal: expect.any(AbortSignal) },
        ]),
      )
      expect(getInput('scim-base-url').value).toContain('/orgs/org-2/scim/v2')
    })
  })

  describe('set-up', () => {
    beforeEach(() => {
      answers[PATH] = notConfigured()
    })

    it('tells an admin that an owner can set it up', async () => {
      await mountPage('admin')

      expect(wrapper.text()).toContain('An owner can set it up')
      expect(findTestId('scim-create')).toBeNull()
      expect(mockGET).toHaveBeenCalledTimes(1)
    })

    it('creates the configuration and shows its token once', async () => {
      await mountPage()
      mockPOST.mockResolvedValue(ok(makeSCIMConfig({ enabled: false, token: TOKEN })))
      expect(text('scim-create')).toBe('Set up SCIM provisioning')
      expect(wrapper.text()).toContain('Provisioning stays disabled until you enable it')
      await click('scim-create')

      expect(mockPOST).toHaveBeenCalledExactlyOnceWith(PATH, { params: { path: { org_id: 'org-1' } } })
      expect(getInput('one-time-secret').value).toBe(TOKEN)
      expect(getInput('scim-enabled').checked).toBe(false)

      await closeTokenDialog()
      expectTokenGone()
      // The configuration outlives the dialog, so the token must not be part of it.
      expect(wrapper.getComponent(SCIMConfigForm).props('config')).not.toHaveProperty('token')
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it('drops the token with the page', async () => {
      await mountPage()
      mockPOST.mockResolvedValue(ok(makeSCIMConfig({ enabled: false, token: TOKEN })))
      await click('scim-create')
      wrapper.unmount()
      await flushPromises()

      expectTokenGone()
      await mountPage()
      expectTokenGone()
    })

    it('drops a shown token when the organization changes', async () => {
      await mountPage()
      mockPOST.mockResolvedValue(ok(makeSCIMConfig({ enabled: false, token: TOKEN })))
      await click('scim-create')
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()

      expectTokenGone()
    })

    it('drops a shown token on sign-out, before the page is left', async () => {
      await mountPage()
      mockPOST.mockResolvedValue(ok(makeSCIMConfig({ enabled: false, token: TOKEN })))
      await click('scim-create')
      expect(getInput('one-time-secret').value).toBe(TOKEN)
      useAuthStore().clearAuth()
      await flushPromises()

      expectTokenGone()
    })

    it('shows no token of an organization that is no longer active', async () => {
      await mountPage()
      let resolve!: (result: unknown) => void
      mockPOST.mockReturnValue(new Promise((r) => (resolve = r)))
      await click('scim-create')
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      resolve(ok(makeSCIMConfig({ token: TOKEN })))
      await flushPromises()

      expectTokenGone()
      expect(wrapper.text()).toContain('SCIM provisioning is not set up')
    })

    it('can be set up while the answer for another organization is still open', async () => {
      await mountPage()
      mockPOST.mockReturnValueOnce(new Promise(() => {}))
      await click('scim-create')
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()

      expect(getInput('scim-create').disabled).toBe(false)
      mockPOST.mockResolvedValue(ok(makeSCIMConfig({ org_id: 'org-2', token: TOKEN })))
      await click('scim-create')
      expect(mockPOST.mock.lastCall![1]).toEqual({ params: { path: { org_id: 'org-2' } } })
      expect(getInput('one-time-secret').value).toBe(TOKEN)
    })

    it('stays busy when the answer for another organization arrives', async () => {
      await mountPage()
      let answer!: (result: unknown) => void
      mockPOST.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))
      await click('scim-create')
      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      mockPOST.mockReturnValueOnce(new Promise(() => {}))
      await click('scim-create')
      answer(problem(500, undefined, 'internal error'))
      await flushPromises()

      expect(getInput('scim-create').disabled).toBe(true)
      expect(findTestId('scim-create-error')).toBeNull()
    })

    it('links to the SSO page when there is no connection yet', async () => {
      await mountPage()
      mockPOST.mockResolvedValue(
        problem(400, undefined, 'SSO connection required before enabling SCIM'),
      )
      await click('scim-create')

      const error = findTestId('scim-create-error')!
      expect(error.textContent).toContain('SSO connection required before enabling SCIM')
      expect(error.querySelector('a')!.getAttribute('href')).toBe('/settings/sso')
    })

    it.each([
      [() => Promise.resolve(problem(403, undefined, 'insufficient role')), 'insufficient role'],
      [() => Promise.reject(new Error('boom')), 'Could not set up SCIM provisioning. Please try again.'],
    ])('shows another failure without that link', async (answer, message) => {
      await mountPage()
      mockPOST.mockImplementation(answer)
      await click('scim-create')

      expect(text('scim-create-error')).toBe(message)
      expect(findTestId('scim-create-error')!.querySelector('a')).toBeNull()
      expect(getInput('scim-create').disabled).toBe(false)
    })
  })

  // Another owner, or a request whose answer was lost, changed what is stored.
  describe('settings that are not as the page shows them', () => {
    it('shows a configuration that was already set up, and how to get a token for it', async () => {
      answers[PATH] = notConfigured()
      await mountPage()
      answers[PATH] = ok(makeSCIMConfig())
      mockPOST.mockResolvedValue(problem(409, undefined, 'SCIM configuration already exists'))
      await click('scim-create')

      expect(findTestId('scim-form')).not.toBeNull()
      expect(text('page-notice')).toBe(
        'SCIM provisioning was already set up. If its token was not saved, rotate it.',
      )
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it.each([
      ['is there', () => ok(makeSCIMConfig()), 'scim-form'],
      ['is not there', notConfigured, 'scim-create'],
    ])('loads the page again after a set-up without an answer, when the configuration %s', async (_what, stored, shown) => {
      answers[PATH] = notConfigured()
      await mountPage()
      answers[PATH] = stored()
      mockPOST.mockResolvedValue(problem(504, undefined, 'Please try again.'))
      await click('scim-create')

      expect(findTestId(shown)).not.toBeNull()
      expect(text('page-notice')).toBe(
        'No answer came back, so SCIM provisioning may have been set up all the same. This page shows what is saved. If it was set up, rotate the token to see one.',
      )
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it.each(['save', 'rotation'])('shows that a configuration is gone after a %s', async (what) => {
      await mountPage()
      answers[PATH] = notConfigured()
      mockPATCH.mockResolvedValue(notConfigured())
      mockPOST.mockResolvedValue(notConfigured())
      if (what === 'save') {
        await select('scim-default-role', 'member')
        await wrapper.get('[data-testid="scim-form"]').trigger('submit')
      } else {
        await click('scim-rotate')
        await clickTestId('confirm-action')
      }
      await flushPromises()

      expect(findTestId('scim-create')).not.toBeNull()
      expect(findTestId('confirm-action')).toBeNull()
      expect(text('page-notice')).toBe('This page was out of date. It shows the saved settings now.')
    })
  })

  describe('configuration', () => {
    it('sends once while a save runs', async () => {
      await mountPage()
      await select('scim-default-role', 'member')
      mockPATCH.mockReturnValueOnce(new Promise(() => {}))
      await wrapper.get('[data-testid="scim-form"]').trigger('submit')
      await wrapper.get('[data-testid="scim-form"]').trigger('submit')

      expect(mockPATCH).toHaveBeenCalledTimes(1)
    })

    it('shows an admin the values and no controls to change them', async () => {
      await mountPage('admin')

      expect(getInput('scim-base-url').value).toBe(
        `${window.location.origin}/api/v1/orgs/org-1/scim/v2`,
      )
      expect(wrapper.text()).toContain('Your identity provider must be able to reach it.')
      expect(text('scim-token-prefix')).toContain('SCIMPREFIX')
      expect(text('scim-enabled-value')).toBe('Yes')
      expect(text('scim-default-role-value')).toBe('Viewer')
      for (const id of ['scim-form', 'scim-enabled', 'scim-default-role', 'scim-rotate', 'scim-delete']) {
        expect(findTestId(id)).toBeNull()
      }
      expect(findTestId('edit-mapping-scim-group-001')).not.toBeNull()
    })

    it('saves only what changed', async () => {
      await mountPage()
      mockPATCH.mockResolvedValue(ok(makeSCIMConfig({ default_role: 'member' })))
      await select('scim-default-role', 'member')
      await wrapper.get('[data-testid="scim-form"]').trigger('submit')
      await flushPromises()

      expect(mockPATCH).toHaveBeenCalledExactlyOnceWith(PATH, {
        params: { path: { org_id: 'org-1' } },
        body: { default_role: 'member' },
      })
      expect(text('scim-form-outcome')).toBe('Saved.')
    })

    it('sends nothing when nothing changed', async () => {
      await mountPage()
      await wrapper.get('[data-testid="scim-form"]').trigger('submit')

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(text('scim-form-outcome')).toBe('No changes to save.')
    })

    it('disables provisioning, and shows a refusal', async () => {
      await mountPage()
      mockPATCH.mockResolvedValue(problem(403, undefined, 'insufficient role'))
      getInput('scim-enabled').click()
      await wrapper.get('[data-testid="scim-form"]').trigger('submit')
      await flushPromises()

      expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { enabled: false } })
      expect(text('scim-form-error')).toBe('insufficient role')
    })

    describe('without an answer to a save', () => {
      const save = async () => {
        await wrapper.get('[data-testid="scim-form"]').trigger('submit')
        await flushPromises()
      }

      it('says that it may be saved, and can be saved again', async () => {
        await mountPage()
        await select('scim-default-role', 'member')
        mockPATCH.mockResolvedValue(noAnswer())
        await save()
        expect(text('scim-form-error')).toBe(MAYBE_SAVED)
        expect((findTestId('scim-default-role') as HTMLSelectElement).value).toBe('member')

        mockPATCH.mockResolvedValue(ok(makeSCIMConfig({ default_role: 'member' })))
        await save()
        expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { default_role: 'member' } })
        expect(text('scim-form-outcome')).toBe('Saved.')
      })

      it('keeps an edit that is not stored', async () => {
        await mountPage()
        await click('scim-enabled')
        const edited = getInput('scim-enabled').checked
        answers[PATH] = ok(makeSCIMConfig())
        mockPATCH.mockResolvedValue(noAnswer())
        await save()
        expect(getInput('scim-enabled').checked).toBe(edited)
        await save()
        expect(mockPATCH.mock.lastCall![1]).toMatchObject({ body: { enabled: edited } })
      })

      it('compares with what is stored by then', async () => {
        await mountPage()
        await select('scim-default-role', 'member')
        answers[PATH] = ok(makeSCIMConfig({ default_role: 'member', enabled: false }))
        mockPATCH.mockResolvedValue(noAnswer())
        await save()
        expect(getInput('scim-enabled').checked).toBe(false)

        mockPATCH.mockClear()
        await select('scim-default-role', 'viewer')
        await save()
        expect(mockPATCH.mock.calls.map((c) => (c[1] as { body: unknown }).body)).toEqual([{ default_role: 'viewer' }])
      })
    })

    it('rotates the token after a warning, and shows the replacement once', async () => {
      await mountPage()
      await click('scim-rotate')
      expect(bodyText()).toContain('stops working at once')
      expect(mockPOST).not.toHaveBeenCalled()

      mockPOST.mockResolvedValue(ok({ token: TOKEN, token_prefix: 'OTHERPREFIX' }))
      await click('confirm-action')
      expect(mockPOST).toHaveBeenCalledExactlyOnceWith('/orgs/{org_id}/sso/scim/rotate-token', {
        params: { path: { org_id: 'org-1' } },
      })
      expect(findTestId('confirm-action')).toBeNull()
      expect(getInput('one-time-secret').value).toBe(TOKEN)
      expect(text('scim-token-prefix')).toContain('OTHERPREFIX')

      await closeTokenDialog()
      expectTokenGone()
    })

    it('keeps the dialog open when the rotation fails', async () => {
      await mountPage()
      await click('scim-rotate')
      mockPOST.mockResolvedValue(problem(403, undefined, 'insufficient role'))
      await click('confirm-action')

      expect(text('confirm-error')).toBe('insufficient role')
      expect(findTestId('one-time-secret')).toBeNull()
    })

    // The token that no answer brought cannot be read again, and another rotation makes one that can.
    it('says that a rotation without an answer may have worked, and shows the prefix that is stored', async () => {
      await mountPage()
      await click('scim-rotate')
      answers[PATH] = ok(makeSCIMConfig({ token_prefix: 'OTHERPREFIX' }))
      mockPOST.mockResolvedValue(problem(503, undefined, 'Could not reach the server.'))
      await click('confirm-action')

      expect(text('confirm-error')).toBe(
        'No answer came back. The token may have been replaced all the same, and the replacement cannot be shown any more. Rotate again to see a token.',
      )
      expect(findTestId('one-time-secret')).toBeNull()
      expect(text('scim-token-prefix')).toContain('OTHERPREFIX')
    })

    it('deletes after the organization name is typed', async () => {
      await mountPage()
      await click('scim-delete')
      expect(bodyText()).toContain('Provisioning stops')
      expect(getInput('confirm-action').disabled).toBe(true)
      await setInputValue('confirm-phrase', 'Acme')
      await flushPromises()
      mockDELETE.mockResolvedValue(ok(undefined))
      answers[PATH] = notConfigured()
      await click('confirm-action')

      expect(mockDELETE).toHaveBeenCalledExactlyOnceWith(PATH, { params: { path: { org_id: 'org-1' } } })
      expect(findTestId('scim-create')).not.toBeNull()
      expect(text('page-notice')).toBe('The SCIM configuration was deleted.')

      useAuthStore().setActiveOrg('org-2')
      await flushPromises()
      expect(text('page-notice')).toBe('')
      expect(document.activeElement).toBe(wrapper.get('h1').element)
    })

    it('shows a failed deletion in the dialog', async () => {
      await mountPage()
      await click('scim-delete')
      await setInputValue('confirm-phrase', 'Acme')
      await flushPromises()
      mockDELETE.mockResolvedValue(problem(403, undefined, 'insufficient role'))
      await click('confirm-action')

      expect(text('confirm-error')).toBe('insufficient role')
    })
  })

  describe('groups', () => {
    const row = () => wrapper.get('[data-testid="scim-group-scim-group-001"]').text()

    it('lists name, members and mappings', async () => {
      answers[GROUPS_PATH] = ok({
        items: [
          makeSCIMGroup({ mapped_role: 'admin', mapped_group_id: 'grp-2' }),
          makeSCIMGroup({ id: 'g2', display_name: '<b>Interns</b>', member_count: 0 }),
        ],
      })
      await mountPage()

      expect(row()).toContain('Platform Engineering')
      expect(row()).toContain('4')
      expect(row()).toContain('Admin')
      expect(row()).toContain('Security')
      expect(wrapper.get('[data-testid="scim-group-g2"]').text()).toContain('<b>Interns</b>')
      expect(getInput('edit-mapping-g2').getAttribute('aria-label')).toBe('Edit mapping of <b>Interns</b>')
    })

    it('opens a mapping from the first column, which a narrow screen shows without scrolling', async () => {
      await mountPage('admin')
      const [name] = wrapper.get('[data-testid="scim-group-scim-group-001"]').findAll('td')
      await name!.get('button').trigger('click')
      await flushPromises()

      expect(name!.text()).toBe('Platform Engineering')
      expect(document.querySelector('[role="dialog"]')!.textContent).toContain('Platform Engineering')
    })

    it('says so when the identity provider has sent no group', async () => {
      answers[GROUPS_PATH] = ok({ items: [] })
      await mountPage()

      expect(wrapper.text()).toContain('No groups yet')
      expect(wrapper.find('table').exists()).toBe(false)
    })

    it('shows a failed list with a retry, and the configuration beside it', async () => {
      answers[GROUPS_PATH] = problem(500, undefined, 'internal error')
      await mountPage()
      expect(wrapper.text()).toContain('Failed to load groups. Please try again.')
      expect(findTestId('scim-form')).not.toBeNull()

      answers[GROUPS_PATH] = ok({ items: [makeSCIMGroup()] })
      await click('retry')
      expect(row()).toContain('Platform Engineering')
    })

    it('says that a mapped group is unknown when it was deleted', async () => {
      answers[GROUPS_PATH] = ok({ items: [makeSCIMGroup({ mapped_group_id: 'grp-gone' })] })
      await mountPage()

      expect(row()).toContain('Unknown group')
    })
  })

  describe('mapping', () => {
    async function openMapping(group: Parameters<typeof makeSCIMGroup>[0] = {}, role = 'owner') {
      answers[GROUPS_PATH] = ok({ items: [makeSCIMGroup(group)] })
      await mountPage(role)
      await click('edit-mapping-scim-group-001')
    }

    function answerMapping(mapped_role: string | null, mapped_group_id: string | null) {
      const { member_count: _, ...group } = makeSCIMGroup()
      mockPATCH.mockResolvedValue(
        ok({ ...group, mapped_role, mapped_group_id, updated_at: '2025-01-16T00:00:00Z' }),
      )
    }

    const sentBody = () => (mockPATCH.mock.lastCall![1] as { body: unknown }).body

    it('offers the roles and the groups of the organization', async () => {
      await openMapping()

      expect(optionsOf('mapping-role')).toEqual(['None', 'Viewer', 'Member', 'Admin'])
      expect(optionsOf('mapping-group')).toEqual(['None', 'Engineering', 'Security'])
    })

    it('confirms a changed role with the member count, and sends only the role', async () => {
      await openMapping({ mapped_group_id: 'grp-1' })
      await select('mapping-role', 'member')
      await click('mapping-save')

      expect(mockPATCH).not.toHaveBeenCalled()
      const dialog = document.querySelector('[role="alertdialog"]')!.textContent
      expect(dialog).toContain('4 members')
      expect(dialog).toContain('Platform Engineering')
      expect(dialog).toContain('Owners and members exempt from SCIM keep their role.')

      answerMapping('member', 'grp-1')
      await click('confirm-action')
      expect(mockPATCH).toHaveBeenCalledExactlyOnceWith(MAPPING_PATH, {
        params: { path: { org_id: 'org-1', id: 'scim-group-001' } },
        body: { mapped_role: 'member' },
      })
      expect(findTestId('mapping-save')).toBeNull()
      const row = wrapper.get('[data-testid="scim-group-scim-group-001"]').text()
      expect(row).toContain('Member')
      expect(row).toContain('4')
    })

    it('returns focus to the row after a confirmed change', async () => {
      await mountPage()
      const opener = findTestId('edit-mapping-scim-group-001')!
      opener.focus()
      await click('edit-mapping-scim-group-001')
      await select('mapping-role', 'member')
      findTestId('mapping-save')!.focus()
      await click('mapping-save')
      answerMapping('member', null)
      await click('confirm-action')

      await vi.waitFor(() => expect(document.activeElement).toBe(opener))
      // The dialogs give focus back in timers, so the last of them must leave it there.
      await new Promise((resolve) => setTimeout(resolve, 20))
      expect(document.activeElement).toBe(opener)
    })

    it('says that the groups are loading, not that they failed', async () => {
      answers[ORG_GROUPS_PATH] = new Promise(() => {})
      await openMapping({ mapped_group_id: 'grp-1' })

      expect(text('mapping-groups-loading')).toBe('Loading groups...')
      expect(findTestId('mapping-groups-failed')).toBeNull()
    })

    it('clears the role with an empty text', async () => {
      await openMapping({ mapped_role: 'admin' })
      await select('mapping-role', '')
      await click('mapping-save')
      answerMapping(null, null)
      await click('confirm-action')

      expect(sentBody()).toEqual({ mapped_role: '' })
    })

    it('sends a changed group alone at once', async () => {
      await openMapping({ mapped_role: 'admin' })
      answerMapping('admin', 'grp-2')
      await select('mapping-group', 'grp-2')
      await click('mapping-save')

      expect(sentBody()).toEqual({ mapped_group_id: 'grp-2' })
      expect(findTestId('mapping-save')).toBeNull()
      expect(wrapper.get('[data-testid="scim-group-scim-group-001"]').text()).toContain('Security')
    })

    it('clears the group with null', async () => {
      await openMapping({ mapped_group_id: 'grp-1' })
      answerMapping(null, null)
      await select('mapping-group', '')
      await click('mapping-save')

      expect(sentBody()).toEqual({ mapped_group_id: null })
    })

    it('sends both when both changed', async () => {
      await openMapping({ mapped_role: 'viewer' })
      answerMapping('admin', 'grp-1')
      await select('mapping-role', 'admin')
      await select('mapping-group', 'grp-1')
      await click('mapping-save')
      await click('confirm-action')

      expect(sentBody()).toEqual({ mapped_role: 'admin', mapped_group_id: 'grp-1' })
    })

    it('closes without a request when nothing changed', async () => {
      await openMapping({ mapped_role: 'viewer' })
      await click('mapping-save')

      expect(mockPATCH).not.toHaveBeenCalled()
      expect(findTestId('mapping-save')).toBeNull()
    })

    it('keeps a mapping to a deleted group unless it is changed', async () => {
      await openMapping({ mapped_group_id: 'grp-gone' })
      expect(optionsOf('mapping-group')).toEqual(['None', 'Unknown group', 'Engineering', 'Security'])
      expect((findTestId('mapping-group') as HTMLSelectElement).value).toBe('grp-gone')

      await select('mapping-role', 'viewer')
      await click('mapping-save')
      answerMapping('viewer', 'grp-gone')
      await click('confirm-action')
      expect(sentBody()).toEqual({ mapped_role: 'viewer' })
    })

    it('leaves the role editable when the groups cannot be loaded', async () => {
      answers[ORG_GROUPS_PATH] = problem(500, undefined, 'internal error')
      await openMapping({ mapped_group_id: 'grp-1' })
      expect(findTestId('mapping-group')).toBeNull()
      expect(text('mapping-groups-failed')).toContain('could not be loaded')

      await select('mapping-role', 'viewer')
      await click('mapping-save')
      answerMapping('viewer', 'grp-1')
      await click('confirm-action')
      expect(sentBody()).toEqual({ mapped_role: 'viewer' })
    })

    it('shows a refusal in the dialog', async () => {
      await openMapping()
      mockPATCH.mockResolvedValue(problem(400, undefined, 'notification group not found or deleted'))
      await select('mapping-group', 'grp-1')
      await click('mapping-save')

      expect(text('mapping-error')).toBe('notification group not found or deleted')
      expect(findTestId('mapping-save')).not.toBeNull()
    })

    describe('without an answer to a save', () => {
      it('says that it may be saved, and compares with what is stored by then', async () => {
        await openMapping({ mapped_group_id: 'grp-1' })
        await select('mapping-group', 'grp-2')
        answers[GROUPS_PATH] = ok({ items: [makeSCIMGroup({ mapped_group_id: 'grp-2', mapped_role: 'viewer' })] })
        mockPATCH.mockResolvedValue(noAnswer())
        await click('mapping-save')
        expect(text('mapping-error')).toBe(MAYBE_SAVED)
        expect((findTestId('mapping-role') as HTMLSelectElement).value).toBe('viewer')
        expect(wrapper.get('[data-testid="scim-group-scim-group-001"]').text()).toContain('Security')

        answerMapping('viewer', 'grp-1')
        await select('mapping-group', 'grp-1')
        await click('mapping-save')
        expect(sentBody()).toEqual({ mapped_group_id: 'grp-1' })
        expect(findTestId('mapping-save')).toBeNull()
      })

      it('says so in the confirmation of a role, and closes without a request when the role is stored', async () => {
        await openMapping()
        await select('mapping-role', 'member')
        await click('mapping-save')
        answers[GROUPS_PATH] = ok({ items: [makeSCIMGroup({ mapped_role: 'member' })] })
        mockPATCH.mockResolvedValue(noAnswer())
        await click('confirm-action')
        expect(text('confirm-error')).toBe(MAYBE_SAVED)

        await click('confirm-action')
        expect(mockPATCH).toHaveBeenCalledTimes(1)
        expect(findTestId('confirm-action')).toBeNull()
        expect(findTestId('mapping-save')).toBeNull()
      })
    })

    it('shows a refused role change in the confirmation', async () => {
      await openMapping()
      mockPATCH.mockResolvedValue(problem(404, undefined, 'SCIM group not found'))
      await select('mapping-role', 'viewer')
      await click('mapping-save')
      await click('confirm-action')

      expect(text('confirm-error')).toBe('SCIM group not found')
    })

    it.each([
      ['admin', true],
      ['owner', false],
    ])('warns %s that their own role can change: %s', async (role, warned) => {
      await openMapping({}, role)
      await select('mapping-role', 'viewer')
      await click('mapping-save')

      expect(bodyText().includes('your own role')).toBe(warned)
    })
  })
})
