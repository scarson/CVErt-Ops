// ABOUTME: Tests for the site admin system view against the real API client.
// ABOUTME: Covers health checks answered with 200 and 503, session refresh, the error of each card, and the other cards.

import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { json, problemResponse, requestsTo, resetApiServer, respondTo } from '@/__tests__/apiServer'
import AdminSystemView from '../AdminSystemView.vue'

const DOCTOR = 'GET /admin/doctor'
const CHECKS_FAILED = 'The health checks could not be run.'

const healthyDoctor = {
  status: 'healthy',
  checks: [
    { name: 'database', status: 'pass', message: 'connected' },
    { name: 'redis', status: 'pass', message: 'connected' },
  ],
}

const unhealthyDoctor = {
  status: 'unhealthy',
  checks: [
    { name: 'database', status: 'fail', message: 'connection refused' },
    { name: 'redis', status: 'pass', message: 'connected' },
  ],
}

let wrapper: VueWrapper | undefined

async function mountView() {
  wrapper = mount(AdminSystemView)
  await flushPromises()
  return wrapper
}

async function runChecks(view: VueWrapper) {
  await view.get('button').trigger('click')
  await flushPromises()
}

beforeEach(() => {
  resetApiServer()
  respondTo('GET /admin/version', () => problemResponse(500))
  respondTo('GET /admin/config', () => problemResponse(500))
})

afterEach(() => wrapper?.unmount())

describe('AdminSystemView doctor response handling', () => {
  it('populates doctor data from a 200 response', async () => {
    respondTo(DOCTOR, () => json(healthyDoctor))
    const view = await mountView()

    expect(view.text()).toContain('healthy')
    expect(view.text()).toContain('database')
    expect(view.text()).not.toContain(CHECKS_FAILED)
  })

  it('populates doctor data from a 503 response', async () => {
    respondTo(DOCTOR, () => json(unhealthyDoctor, 503))
    const view = await mountView()

    expect(view.text()).toContain('unhealthy')
    expect(view.text()).toContain('database')
    expect(view.text()).toContain('connection refused')
    expect(view.text()).not.toContain(CHECKS_FAILED)
  })

  it('handles 503 response when Run button is clicked', async () => {
    respondTo(DOCTOR, () => json(healthyDoctor))
    const view = await mountView()

    respondTo(DOCTOR, () => json(unhealthyDoctor, 503))
    await runChecks(view)

    expect(view.text()).toContain('unhealthy')
    expect(view.text()).toContain('connection refused')
  })

  it('does NOT populate doctor data on 500 — only 200 and 503 are valid', async () => {
    respondTo(DOCTOR, () => json(unhealthyDoctor, 500))
    const view = await mountView()

    expect(view.text()).not.toContain('unhealthy')
    expect(view.text()).not.toContain('connection refused')
    expect(view.text()).toContain(CHECKS_FAILED)
  })

  it('refreshes an expired session and shows the checks', async () => {
    let refreshed = false
    respondTo('POST /auth/refresh', () => {
      refreshed = true
      return new Response(null, { status: 200 })
    })
    respondTo(DOCTOR, () => (refreshed ? json(unhealthyDoctor, 503) : problemResponse(401)))
    const view = await mountView()

    expect(requestsTo('POST /auth/refresh')).toHaveLength(1)
    expect(view.text()).toContain('connection refused')
  })

  it.each([
    ['401 with no session to refresh', () => problemResponse(401), 'Your session has ended or could not be renewed.'],
    ['403', () => problemResponse(403), 'refused'],
    ['500', () => problemResponse(500), CHECKS_FAILED],
    ['502 with no body', () => new Response(null, { status: 502, headers: { 'Content-Length': '0' } }), CHECKS_FAILED],
    ['503 from a proxy, not from the checks', () => new Response('<h1>Unavailable</h1>', { status: 503 }), CHECKS_FAILED],
    ['200 that is not a check result', () => json({}), CHECKS_FAILED],
    ['no answer', () => Promise.reject(new TypeError('Failed to fetch')), 'Could not reach the server. Check your connection and try again.'],
  ])('replaces an earlier healthy result with an error on %s', async (_, answer, text) => {
    respondTo('POST /auth/refresh', () => problemResponse(401))
    respondTo(DOCTOR, () => json(healthyDoctor))
    const view = await mountView()
    expect(view.text()).toContain('healthy')

    respondTo(DOCTOR, answer)
    await runChecks(view)
    expect(view.text()).not.toContain('healthy')
    expect(view.text()).not.toContain('connected')
    // Only the health checks run again.
    expect(view.findAll('[role="alert"]').at(-2)!.text()).toContain(text)

    // The checks can be run again from the error.
    respondTo(DOCTOR, () => json(healthyDoctor))
    await runChecks(view)
    expect(view.text()).toContain('healthy')
    expect(view.text()).not.toContain(text)
  })
})

describe('AdminSystemView version and configuration', () => {
  beforeEach(() => respondTo(DOCTOR, () => json(healthyDoctor)))

  it('shows the version and configuration', async () => {
    respondTo('GET /admin/version', () =>
      json({ version: 'v1.2.3', commit: 'abc1234', build_time: '2026-01-01', go_version: 'go1.27' }),
    )
    respondTo('GET /admin/config', () => json({ LOG_LEVEL: 'debug' }))
    const view = await mountView()

    expect(view.text()).toContain('v1.2.3')
    expect(view.get('pre').text()).toContain('"LOG_LEVEL": "debug"')
    expect(view.find('[role="alert"]').exists()).toBe(false)
  })

  it('says which of them could not be loaded', async () => {
    const view = await mountView()

    expect(view.findAll('[role="alert"]').map((alert) => alert.text())).toEqual([
      'The version could not be loaded.',
      'The configuration could not be loaded.',
    ])
    expect(view.text()).toContain('healthy')
  })
})
