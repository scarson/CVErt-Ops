// ABOUTME: Tests for the affected products section of the CVE detail page.
// ABOUTME: Covers package ranges, NVD CPE matches, the CNA's own list, and CPEs without an affected claim.

import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import type { components } from '@/lib/api/schema'
import CveAffectedProducts from '@/components/cve/CveAffectedProducts.vue'

type Schemas = components['schemas']

const LOG4J_CPE = 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*'

function mountSection(props: {
  packages?: Schemas['AffectedPackageResponse'][]
  cpeMatches?: Schemas['CPEMatchResponse'][]
  cnaAffected?: Schemas['CNAAffectedResponse'][]
  cpes?: Schemas['AffectedCPEResponse'][]
}) {
  return mount(CveAffectedProducts, {
    props: { packages: [], cpeMatches: [], cnaAffected: [], cpes: [], ...props },
  })
}

// The status badge and the version text of each line, joined by a space.
function cnaVersions(versions: Schemas['CNAVersionResponse'][]) {
  const wrapper = mountSection({ cnaAffected: [{ product: 'Widget', versions }] })
  return wrapper
    .findAll('[data-testid="cna-version"]')
    .map((line) => Array.from(line.element.children, (child) => child.textContent!.trim()).join(' '))
}

describe('CveAffectedProducts', () => {
  it('says so when no source lists an affected product', () => {
    expect(mountSection({}).text()).toBe('No affected products listed')
  })

  describe('packages', () => {
    it('shows the last affected version of a range that names no fix', () => {
      const wrapper = mountSection({
        packages: [
          { ecosystem: 'npm', package_name: 'left-pad', introduced: '1.0.0', last_affected: '1.3.0' },
        ],
      })

      const card = wrapper.find('[data-testid="affected-package"]').text()
      expect(card).toContain('Introduced: 1.0.0')
      expect(card).toContain('Last affected: 1.3.0')
      expect(card).not.toContain('Fixed')
    })

    // The server keeps a package without bounds when it cannot store the versions a source lists.
    it('says that the versions are not stated for a package without a range', () => {
      const wrapper = mountSection({ packages: [{ ecosystem: 'npm', package_name: 'left-pad' }] })

      expect(wrapper.find('[data-testid="affected-package"]').text()).toContain(
        'Affected versions: not stated',
      )
    })
  })

  describe('NVD CPE matches', () => {
    it('shows each version range of a CPE under the CPE', () => {
      const match = { cpe: LOG4J_CPE, cpe_normalized: 'cpe:2.3:a:apache:log4j' }
      const wrapper = mountSection({
        cpeMatches: [
          { ...match, version_start_including: '2.0', version_end_excluding: '2.3.1' },
          { ...match, version_start_excluding: '2.4', version_end_including: '2.14.1' },
          { ...match, version_end_excluding: '1.9' },
        ],
      })

      const cards = wrapper.findAll('[data-testid="cpe-match"]')
      expect(cards).toHaveLength(1)
      expect(cards[0]!.text()).toContain(LOG4J_CPE)
      expect(cards[0]!.findAll('li').map((line) => line.text())).toEqual([
        'From 2.0 up to, but not including, 2.3.1',
        'After 2.4 up to and including 2.14.1',
        'Up to, but not including, 1.9',
      ])
    })

    it('adds no version text to a CPE without a range', () => {
      const cpe = 'cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*'
      const wrapper = mountSection({
        cpeMatches: [{ cpe, cpe_normalized: 'cpe:2.3:a:apache:log4j' }],
      })

      expect(wrapper.find('[data-testid="cpe-match"]').text()).toBe(cpe)
    })

    it.each([LOG4J_CPE, String.raw`cpe:2.3:a:apache\:x:log4j\!:*:*:*:*:*:*:*:*`])(
      'says that every version of %s is affected when a match has no range',
      (cpe) => {
        const match = { cpe, cpe_normalized: cpe }
        const wrapper = mountSection({
          cpeMatches: [{ ...match, version_end_excluding: '1.9' }, match],
        })

        expect(wrapper.findAll('[data-testid="cpe-match"] li').map((line) => line.text())).toEqual([
          'Up to, but not including, 1.9',
          'All versions',
        ])
      },
    )
  })

  describe('CNA list', () => {
    it('shows a CVE that only its CNA describes', () => {
      const wrapper = mountSection({
        cnaAffected: [
          {
            vendor: 'Acme',
            product: 'Widget',
            default_status: 'unaffected',
            versions: [{ version: '1.0', less_than: '1.4', status: 'affected' }],
          },
        ],
      })

      expect(wrapper.text()).not.toContain('No affected products listed')
      const card = wrapper.find('[data-testid="cna-affected"]').text()
      expect(card).toContain('Acme Widget')
      expect(card).toContain('From 1.0 up to, but not including, 1.4')
      expect(card).toContain('All other versions: unaffected')
    })

    it('shows the status of every version, so an unaffected one is not read as affected', () => {
      expect(
        cnaVersions([
          { version: '1.0', status: 'affected' },
          { version: '1.1', status: 'unaffected' },
          { version: '2.0', less_than_or_equal: '2.5', status: 'unknown' },
          { version: '3.0' },
        ]),
      ).toEqual([
        'affected 1.0',
        'unaffected 1.1',
        'unknown From 2.0 up to and including 2.5',
        'unknown 3.0',
      ])
    })

    // In a CVE record an upper bound of * means that the range has none.
    it('shows a range without an upper bound as open', () => {
      expect(cnaVersions([{ version: '2.0', less_than: '*', status: 'affected' }])).toEqual([
        'affected From 2.0',
      ])
    })

    it('names the versions of an entry that gives no version number', () => {
      expect(
        cnaVersions([
          { less_than: '*', status: 'affected' },
          { version: '*', status: 'affected' },
          { status: 'affected' },
        ]),
      ).toEqual(['affected All versions', 'affected All versions', 'affected Version not stated'])
    })

    // A CVE record's default status is unknown when the CNA leaves it out.
    it('says that the status of versions the CNA does not mention is unknown', () => {
      const wrapper = mountSection({
        cnaAffected: [
          { product: 'Widget', versions: [{ version: '1.0', status: 'affected' }] },
          { product: 'Gadget', versions: [] },
        ],
      })

      const cards = wrapper.findAll('[data-testid="cna-affected"]')
      expect(cards[0]!.text()).toContain('All other versions: unknown')
      expect(cards[1]!.text()).toContain('All versions: unknown')
    })

    // MSRC's product names are in this list, for a CVE another authority numbered.
    it('does not give a vendor statement as the CNA\'s', () => {
      const wrapper = mountSection({
        cnaAffected: [
          {
            vendor: 'Microsoft',
            product: 'Microsoft Edge (Chromium-based)',
            versions: [{ less_than: '143.0.3650.80', status: 'affected' }],
          },
        ],
      })

      expect(wrapper.find('h3').text()).toBe('Published by the CVE Numbering Authority or the vendor')
      expect(wrapper.find('[data-testid="cna-version"]').text()).toContain(
        'Up to, but not including, 143.0.3650.80',
      )
    })

    it('shows where the status changes inside a range', () => {
      expect(
        cnaVersions([
          {
            version: '6.1',
            less_than: '7.0',
            status: 'affected',
            changes: [
              { at: '6.1.20', status: 'unaffected' },
              { at: '6.2', status: 'affected' },
            ],
          },
        ]),
      ).toEqual([
        'affected From 6.1 up to, but not including, 7.0; unaffected from 6.1.20; affected from 6.2',
      ])
    })

    it('names an entry by its package and links its collection when that is a web address', () => {
      const wrapper = mountSection({
        cnaAffected: [
          { package_name: 'widget', collection_url: 'https://registry.example.com', versions: [] },
          { package_name: 'gadget', collection_url: 'javascript:alert(1)', versions: [] },
        ],
      })

      const cards = wrapper.findAll('[data-testid="cna-affected"]')
      expect(cards[0]!.text()).toContain('widget')
      expect(cards[0]!.find('a').attributes('href')).toBe('https://registry.example.com')
      expect(cards[1]!.find('a').exists()).toBe(false)
      expect(cards[1]!.text()).toContain('javascript:alert(1)')
    })
  })

  // The raw list includes platforms marked not vulnerable, such as an operating system.
  describe('CPEs named by the sources', () => {
    it('lists them apart, without calling them affected', () => {
      const cpe = 'cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*'
      const wrapper = mountSection({
        packages: [{ ecosystem: 'npm', package_name: 'left-pad', fixed: '1.3.0' }],
        cpes: [{ cpe, cpe_normalized: 'cpe:2.3:o:linux:linux_kernel' }],
      })

      const list = wrapper.find('[data-testid="named-cpes"]')
      expect(list.element.tagName).toBe('DETAILS')
      expect(list.attributes('open')).toBeUndefined()
      expect(list.find('summary').text()).toBe('All CPEs the sources name (1)')
      expect(list.text()).toContain('platforms that are not vulnerable')
      expect(list.text()).toContain(cpe)
    })

    // Red Hat's record of a CVE states what is affected only in this list.
    it('opens the list when nothing else says what is affected', () => {
      const wrapper = mountSection({
        cpes: [
          {
            cpe: 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*',
            cpe_normalized: 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*',
          },
        ],
      })

      expect(wrapper.text()).not.toContain('No affected products listed')
      expect(wrapper.text()).toContain('The sources name products without saying which versions are affected')
      expect(wrapper.find('[data-testid="named-cpes"]').attributes('open')).toBeDefined()
    })
  })
})
