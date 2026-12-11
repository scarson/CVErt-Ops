// ABOUTME: Tests for the CveFixStatus component, the per-distribution fix status of one CVE.
// ABOUTME: Covers status and date labels, grouping, source labels, notes, collapsing, and states.

import { describe, it, expect, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'
import type { components } from '@/lib/api/schema'
import CveFixStatus from '@/components/cve/CveFixStatus.vue'
import { Badge } from '@/components/ui/badge'

type CVEFixStatus = components['schemas']['CVEFixStatus']
type CVEFixStatusRelease = components['schemas']['CVEFixStatusRelease']
type CVEFixStatusPackage = components['schemas']['CVEFixStatusPackage']

function makePackage(overrides: Partial<CVEFixStatusPackage> = {}): CVEFixStatusPackage {
  return {
    name: 'openssl',
    package_kind: 'source',
    source: 'osv',
    status: 'fixed',
    fixed_version: '3.0.15-1~deb12u1',
    fixed_at: '2026-10-04T00:00:00Z',
    fixed_at_source: 'distribution_advisory',
    advisory_ids: ['DSA-5800-1'],
    ...overrides,
  }
}

function unfixedPackage(
  status: CVEFixStatusPackage['status'],
  overrides: Partial<CVEFixStatusPackage> = {},
) {
  return makePackage({
    status,
    fixed_version: null,
    fixed_at: null,
    fixed_at_source: null,
    advisory_ids: [],
    ...overrides,
  })
}

function makeRelease(overrides: Partial<CVEFixStatusRelease> = {}): CVEFixStatusRelease {
  return {
    distribution: 'Debian',
    release: '12',
    ecosystem: 'Debian:12',
    status: 'fixed',
    lists_fixes_only: false,
    packages: [makePackage()],
    days_unfixed: null,
    ...overrides,
  }
}

function makeFixStatus(overrides: Partial<CVEFixStatus> = {}): CVEFixStatus {
  return {
    cve_id: 'CVE-2026-1234',
    cve_status: 'published',
    published: '2026-10-01T00:00:00Z',
    releases: [makeRelease()],
    sources_unavailable: [],
    ...overrides,
  }
}

function debianReleases(count: number): CVEFixStatusRelease[] {
  return Array.from({ length: count }, (_, i) =>
    makeRelease({ release: String(i + 1), ecosystem: `Debian:${i + 1}` }),
  )
}

function mountComponent(props: {
  fixStatus: CVEFixStatus | null
  loading?: boolean
  failed?: boolean
}) {
  return mount(CveFixStatus, {
    props: { loading: false, failed: false, ...props },
  })
}

describe('CveFixStatus', () => {
  describe('status labels', () => {
    const cases: [CVEFixStatusPackage['status'], string][] = [
      ['fixed', 'Fixed'],
      ['fixed_version_unknown', 'Fix version unknown'],
      ['affected_no_fix', 'Affected, no fix'],
      ['not_affected', 'Not affected'],
      ['fix_deferred', 'Fix deferred'],
      ['will_not_fix', 'Will not fix'],
      ['out_of_support', 'Out of support'],
      ['under_investigation', 'Under investigation'],
    ]

    it.each(cases)('labels release and package status %s as "%s"', (status, label) => {
      const pkg = status === 'fixed' ? makePackage() : unfixedPackage(status)
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({ releases: [makeRelease({ status, packages: [pkg] })] }),
      })

      const release = wrapper.find('[data-testid="fix-status-release"]')
      expect(release.find('[data-testid="release-status"]').text()).toBe(label)
      expect(release.find('[data-testid="package-status"]').text()).toBe(label)
    })

    const variants: [CVEFixStatusPackage['status'], string][] = [
      ['affected_no_fix', 'destructive'],
      ['fix_deferred', 'destructive'],
      ['will_not_fix', 'destructive'],
      ['out_of_support', 'destructive'],
      ['under_investigation', 'outline'],
      ['fixed', 'secondary'],
      ['fixed_version_unknown', 'secondary'],
      ['not_affected', 'secondary'],
    ]

    it.each(variants)('shows release status %s with the %s badge', (status, variant) => {
      const pkg = status === 'fixed' ? makePackage() : unfixedPackage(status)
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({ releases: [makeRelease({ status, packages: [pkg] })] }),
      })

      expect(wrapper.findComponent(Badge).props('variant')).toBe(variant)
    })
  })

  describe('fixed version and date', () => {
    const originalTZ = process.env.TZ

    afterEach(() => {
      if (originalTZ === undefined) delete process.env.TZ
      else process.env.TZ = originalTZ
    })

    it('shows the fixed version', () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus() })

      expect(wrapper.find('[data-testid="fix-status-package"]').text()).toContain(
        '3.0.15-1~deb12u1',
      )
    })

    it('shows a fix whose package names no version as fixed, with its date', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              packages: [
                makePackage({
                  name: 'kernel-5.14.0-1.el9',
                  source: 'redhat',
                  fixed_version: null,
                  advisory_ids: ['RHSA-2026:4002'],
                }),
              ],
            }),
          ],
        }),
      })

      const row = wrapper.find('[data-testid="fix-status-package"]')
      expect(row.find('[data-testid="package-status"]').text()).toBe('Fixed')
      expect(row.find('[data-testid="fixed-at"]').text()).toBe(
        'Oct 4, 2026 (distribution advisory)',
      )
      expect(row.text()).not.toContain('null')
    })

    it('labels a date from a distribution advisory', () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus() })

      expect(wrapper.find('[data-testid="fixed-at"]').text()).toBe(
        'Oct 4, 2026 (distribution advisory)',
      )
    })

    it('labels a date first seen by CVErt Ops', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              packages: [
                makePackage({ fixed_at: '2026-10-07T13:45:00Z', fixed_at_source: 'first_seen' }),
              ],
            }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="fixed-at"]').text()).toBe(
        'Oct 7, 2026 (first seen by CVErt Ops)',
      )
    })

    it('labels an unknown date', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              packages: [makePackage({ fixed_at: null, fixed_at_source: 'unknown' })],
            }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="fixed-at"]').text()).toBe('date unknown')
    })

    it('labels a first-seen fix with no date as an unknown date', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              packages: [makePackage({ fixed_at: null, fixed_at_source: 'first_seen' })],
            }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="fixed-at"]').text()).toBe('date unknown')
    })

    it('shows the stored day of the fix in a time zone west of UTC', () => {
      process.env.TZ = 'America/Los_Angeles'
      // Precondition: local-time formatting of a UTC-midnight date shows the previous day here.
      expect(
        new Date('2026-10-04T00:00:00Z').toLocaleDateString('en-US', {
          year: 'numeric',
          month: 'short',
          day: 'numeric',
        }),
      ).toBe('Oct 3, 2026')

      const wrapper = mountComponent({ fixStatus: makeFixStatus() })

      expect(wrapper.find('[data-testid="fixed-at"]').text()).toBe(
        'Oct 4, 2026 (distribution advisory)',
      )
    })

    it('shows no fix date for a package that is not fixed', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              status: 'affected_no_fix',
              packages: [unfixedPackage('affected_no_fix')],
            }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="fixed-at"]').exists()).toBe(false)
    })
  })

  describe('days unfixed', () => {
    it('shows "not fixed, day N" for a release with days_unfixed', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              status: 'affected_no_fix',
              packages: [unfixedPackage('affected_no_fix')],
              days_unfixed: 42,
            }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="days-unfixed"]').text()).toBe('not fixed, day 42')
    })

    it('shows no day count for a release without days_unfixed', () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus() })

      expect(wrapper.find('[data-testid="days-unfixed"]').exists()).toBe(false)
      expect(wrapper.text()).not.toContain('not fixed')
    })
  })

  describe('grouping', () => {
    it('groups releases by distribution in response order', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({ release: '11', ecosystem: 'Debian:11' }),
            makeRelease({ release: '12', ecosystem: 'Debian:12' }),
            makeRelease({
              distribution: 'Ubuntu',
              release: '22.04:LTS',
              ecosystem: 'Ubuntu:22.04:LTS',
            }),
          ],
        }),
      })

      const groups = wrapper.findAll('[data-testid="fix-status-distribution"]')
      expect(groups.map((g) => g.find('h3').text())).toEqual(['Debian', 'Ubuntu'])
      expect(groups[0]!.findAll('[data-testid="release-name"]').map((r) => r.text())).toEqual([
        '11',
        '12',
      ])
      expect(groups[1]!.findAll('[data-testid="release-name"]').map((r) => r.text())).toEqual([
        '22.04:LTS',
      ])
    })

    it('puts releases of one distribution in one group when they are not adjacent', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({ release: '11', ecosystem: 'Debian:11' }),
            makeRelease({ distribution: 'Ubuntu', release: '24.04', ecosystem: 'Ubuntu:24.04' }),
            makeRelease({ release: '12', ecosystem: 'Debian:12' }),
          ],
        }),
      })

      const groups = wrapper.findAll('[data-testid="fix-status-distribution"]')
      expect(groups.map((g) => g.find('h3').text())).toEqual(['Debian', 'Ubuntu'])
      expect(groups[0]!.findAll('[data-testid="release-name"]').map((r) => r.text())).toEqual([
        '11',
        '12',
      ])
    })

    it('names a release that has no release part by its ecosystem', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [makeRelease({ distribution: 'Wolfi', release: '', ecosystem: 'Wolfi' })],
        }),
      })

      expect(wrapper.find('[data-testid="release-name"]').text()).toBe('Wolfi')
    })
  })

  describe('package sources', () => {
    it('labels the OSV and Red Hat entries for one package name separately', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              distribution: 'Red Hat',
              release: 'enterprise_linux:9',
              ecosystem: 'Red Hat:enterprise_linux:9',
              packages: [
                makePackage({
                  name: 'openssl',
                  source: 'osv',
                  package_kind: 'unknown',
                  fixed_version: '1:3.0.7-27.el9',
                }),
                makePackage({
                  name: 'openssl',
                  source: 'redhat',
                  package_kind: 'source',
                  fixed_version: '1:3.0.7-28.el9',
                  advisory_ids: [],
                }),
              ],
            }),
          ],
        }),
      })

      const rows = wrapper.findAll('[data-testid="fix-status-package"]')
      expect(rows).toHaveLength(2)
      expect(rows[0]!.find('[data-testid="package-name"]').text()).toBe('openssl')
      expect(rows[0]!.find('[data-testid="package-source"]').text()).toBe(
        'OSV, package kind unknown',
      )
      expect(rows[0]!.text()).toContain('1:3.0.7-27.el9')
      expect(rows[1]!.find('[data-testid="package-name"]').text()).toBe('openssl')
      expect(rows[1]!.find('[data-testid="package-source"]').text()).toBe('Red Hat, source package')
      expect(rows[1]!.text()).toContain('1:3.0.7-28.el9')
    })

    it('shows a placeholder for a package Red Hat did not name', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({
              packages: [makePackage({ name: '', source: 'redhat', package_kind: 'source' })],
            }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="package-name"]').text()).toBe('(package not named)')
    })

    it('shows advisory IDs', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease({ packages: [makePackage({ advisory_ids: ['DLA-1-1', 'DSA-5800-1'] })] }),
          ],
        }),
      })

      expect(wrapper.find('[data-testid="fix-status-package"]').text()).toContain(
        'DLA-1-1, DSA-5800-1',
      )
    })
  })

  describe('fixes-only note', () => {
    it('shows the note only on releases that list fixes only', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({
          releases: [
            makeRelease(),
            makeRelease({
              distribution: 'Red Hat',
              release: 'enterprise_linux:9',
              ecosystem: 'Red Hat:enterprise_linux:9',
              lists_fixes_only: false,
            }),
            makeRelease({
              distribution: 'Red Hat',
              release: 'enterprise_linux:9::appstream',
              ecosystem: 'Red Hat:enterprise_linux:9::appstream',
              lists_fixes_only: true,
            }),
          ],
        }),
      })

      const releases = wrapper.findAll('[data-testid="fix-status-release"]')
      expect(releases).toHaveLength(3)
      expect(releases[0]!.find('[data-testid="fixes-only-note"]').exists()).toBe(false)
      expect(releases[1]!.find('[data-testid="fixes-only-note"]').exists()).toBe(false)
      const note = releases[2]!.find('[data-testid="fixes-only-note"]')
      expect(note.exists()).toBe(true)
      expect(note.text()).toBe(
        "This release's data lists fixed packages only; a package missing here is not " +
          'evidence that it is unaffected.',
      )
      expect(wrapper.findAll('[data-testid="fixes-only-note"]')).toHaveLength(1)
    })
  })

  describe('collapsing', () => {
    it('shows every release when there are 10', () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases: debianReleases(10) }) })

      expect(wrapper.findAll('[data-testid="fix-status-release"]')).toHaveLength(10)
      expect(wrapper.find('[data-testid="fix-status-toggle"]').exists()).toBe(false)
    })

    it('collapses 11 releases into a per-distribution summary until expanded', async () => {
      const releases = [
        ...debianReleases(4),
        ...Array.from({ length: 7 }, (_, i) =>
          makeRelease({
            distribution: 'Ubuntu',
            release: `2${i}.04`,
            ecosystem: `Ubuntu:2${i}.04`,
          }),
        ),
      ]
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases }) })

      expect(wrapper.findAll('[data-testid="fix-status-release"]')).toHaveLength(0)
      const summary = wrapper
        .findAll('[data-testid="fix-status-summary"] li')
        .map((li) => li.text())
      expect(summary).toEqual(['Debian: 4 releases (4 fixed)', 'Ubuntu: 7 releases (7 fixed)'])

      const toggle = wrapper.find('[data-testid="fix-status-toggle"]')
      expect(toggle.text()).toBe('Show all 11 releases')
      await toggle.trigger('click')

      expect(wrapper.findAll('[data-testid="fix-status-release"]')).toHaveLength(11)
      expect(wrapper.find('[data-testid="fix-status-summary"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="fix-status-toggle"]').text()).toBe('Hide releases')

      await wrapper.find('[data-testid="fix-status-toggle"]').trigger('click')
      expect(wrapper.findAll('[data-testid="fix-status-release"]')).toHaveLength(0)
    })

    it("tallies each distribution's release statuses, worst first", () => {
      const statuses: CVEFixStatusRelease['status'][] = [
        'fixed',
        'not_affected',
        'affected_no_fix',
        'fixed',
        'will_not_fix',
        'fixed_version_unknown',
        'under_investigation',
        'fixed',
        'affected_no_fix',
        'out_of_support',
        'fix_deferred',
      ]
      const releases = statuses.map((status, i) =>
        makeRelease({ status, release: String(i + 1), ecosystem: `Debian:${i + 1}` }),
      )
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases }) })

      expect(wrapper.find('[data-testid="fix-status-summary"] li').text()).toBe(
        'Debian: 11 releases (2 affected, no fix; 1 under investigation; 1 fix deferred; ' +
          '1 will not fix; 1 out of support; 1 fix version unknown; 3 fixed; 1 not affected)',
      )
    })

    it('points the toggle at the region it shows and hides', async () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases: debianReleases(11) }) })

      const toggle = wrapper.find('[data-testid="fix-status-toggle"]')
      const regionId = toggle.attributes('aria-controls')
      expect(regionId).toBeTruthy()
      expect(toggle.attributes('aria-expanded')).toBe('false')
      const region = wrapper.find(`[id="${regionId}"]`)
      expect(region.find('[data-testid="fix-status-summary"]').exists()).toBe(true)

      await toggle.trigger('click')

      expect(wrapper.find('[data-testid="fix-status-toggle"]').attributes('aria-expanded')).toBe(
        'true',
      )
      expect(
        wrapper.find(`[id="${regionId}"]`).findAll('[data-testid="fix-status-release"]'),
      ).toHaveLength(11)
    })

    it('says "1 release" for a distribution with one release in the summary', () => {
      const releases = [
        ...debianReleases(10),
        makeRelease({ distribution: 'Ubuntu', ecosystem: 'Ubuntu:24.04' }),
      ]
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases }) })

      const summary = wrapper
        .findAll('[data-testid="fix-status-summary"] li')
        .map((li) => li.text())
      expect(summary).toEqual(['Debian: 10 releases (10 fixed)', 'Ubuntu: 1 release (1 fixed)'])
    })

    it('collapses again when a different CVE is shown', async () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases: debianReleases(11) }) })
      await wrapper.find('[data-testid="fix-status-toggle"]').trigger('click')
      expect(wrapper.findAll('[data-testid="fix-status-release"]')).toHaveLength(11)

      await wrapper.setProps({
        fixStatus: makeFixStatus({ cve_id: 'CVE-2026-9999', releases: debianReleases(12) }),
      })

      expect(wrapper.findAll('[data-testid="fix-status-release"]')).toHaveLength(0)
      expect(wrapper.find('[data-testid="fix-status-toggle"]').text()).toBe('Show all 12 releases')
    })
  })

  describe('sources unavailable', () => {
    it('names the sources that could not be read', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({ sources_unavailable: ['osv', 'redhat'] }),
      })

      const note = wrapper.find('[data-testid="sources-unavailable"]')
      expect(note.exists()).toBe(true)
      expect(note.text()).toBe(
        'Some data from OSV and Red Hat could not be read for this CVE; entries from that data ' +
          'are not shown.',
      )
    })

    it('shows the note when no releases remain', () => {
      const wrapper = mountComponent({
        fixStatus: makeFixStatus({ releases: [], sources_unavailable: ['redhat'] }),
      })

      expect(wrapper.find('[data-testid="sources-unavailable"]').text()).toContain('Red Hat')
      expect(wrapper.text()).toContain('No distribution fix data for this CVE.')
    })

    it('shows no note when every source was read', () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus() })

      expect(wrapper.find('[data-testid="sources-unavailable"]').exists()).toBe(false)
    })
  })

  describe('states', () => {
    it('shows a loading state', () => {
      const wrapper = mountComponent({ fixStatus: null, loading: true })

      expect(wrapper.text()).toContain('Loading fix status')
    })

    it('shows an empty state when there are no releases', () => {
      const wrapper = mountComponent({ fixStatus: makeFixStatus({ releases: [] }) })

      expect(wrapper.text()).toContain('No distribution fix data for this CVE.')
      expect(wrapper.find('[data-testid="fix-status-release"]').exists()).toBe(false)
    })

    it('shows a quiet error when the fix status could not be loaded', () => {
      const wrapper = mountComponent({ fixStatus: null, failed: true })

      expect(wrapper.text()).toContain('Fix status could not be loaded.')
      expect(wrapper.text()).not.toContain('No distribution fix data')
    })
  })
})
