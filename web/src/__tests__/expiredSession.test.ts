// ABOUTME: Tests what a page and a dialog say when the session has ended, over the real API client.
// ABOUTME: Covers that nothing typed is lost, and that a sign-in in another tab lets the save go through.

import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { flushPromises, type VueWrapper } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from './apiServer'
import { cleanupPortals, clickTestId, findTestId, getInput, setInputValue } from './dom'
import { makeGroup } from './fixtures'
import { mountAt, signIn } from './page'

// Imported here so that loading it does not count against the first test's time.
import '@/views/GroupsView.vue'

const GROUPS = '/orgs/org-1/groups'
const TEXT =
  'Your session has ended or could not be renewed. Reload the page to sign in again. To keep what you entered here, sign in in another tab instead, then try again.'

let wrapper: VueWrapper
let sessionEnded: boolean

// The server refuses everything once the session has ended, also to renew it.
const whileSignedIn = (answer: () => Response) => () => (sessionEnded ? problemResponse(401, 'unauthorized') : answer())

describe('a session that has ended', () => {
  beforeEach(async () => {
    resetApiServer()
    sessionEnded = false
    respondTo(`GET ${GROUPS}`, whileSignedIn(() => json({ items: [] })))
    respondTo(`POST ${GROUPS}`, whileSignedIn(() => json(makeGroup({ name: 'Platform' }), 201)))
    respondTo('POST /auth/refresh', whileSignedIn(() => json({})))
    signIn('admin')
    ;({ wrapper } = await mountAt('/settings/groups'))
  })

  afterEach(() => {
    wrapper.unmount()
    cleanupPortals()
  })

  it('is told in plain words in a dialog, which keeps the input until the user has signed in elsewhere', async () => {
    await clickTestId('new-group-btn')
    await flushPromises()
    await setInputValue('group-name-input', 'Platform')
    sessionEnded = true
    await clickTestId('group-submit-btn')
    await expect.poll(() => findTestId('group-error')?.textContent?.trim()).toBe(TEXT)
    expect(getInput('group-name-input').value).toBe('Platform')
    // Refused, not lost: nothing may have been created, so there is nothing to look for in the list.
    expect(requestsTo(`GET ${GROUPS}`)).toHaveLength(1)

    sessionEnded = false
    await clickTestId('group-submit-btn')
    await expect.poll(() => wrapper.find('tbody').exists() && wrapper.get('tbody').text()).toContain('Platform')
    expect(findTestId('group-name-input')).toBeNull()
  })
})
