// ABOUTME: Tests for the native select and the textarea.
// ABOUTME: Covers v-model in both directions and attributes reaching the element.

import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, ref } from 'vue'
import { NativeSelect } from '@/components/ui/native-select'
import { Textarea } from '@/components/ui/textarea'

function mountForm() {
  return mount(
    defineComponent({
      components: { NativeSelect, Textarea },
      setup() {
        return { severity: ref('high'), limit: ref(25), note: ref('first') }
      },
      template: `
        <NativeSelect id="severity" v-model="severity" class="w-36" aria-describedby="hint">
          <option value="high">High</option>
          <option value="low">Low</option>
        </NativeSelect>
        <NativeSelect id="limit" v-model="limit">
          <option :value="25">25</option>
          <option :value="50">50</option>
        </NativeSelect>
        <Textarea id="note" v-model="note" rows="4" aria-invalid="true" />`,
    }),
  )
}

describe('form controls', () => {
  it('show the bound value and follow it', async () => {
    const wrapper = mountForm()
    const severity = wrapper.get<HTMLSelectElement>('#severity')
    const note = wrapper.get<HTMLTextAreaElement>('#note')
    expect([severity.element.value, note.element.value]).toEqual(['high', 'first'])

    wrapper.vm.severity = 'low'
    wrapper.vm.note = 'second'
    await wrapper.vm.$nextTick()

    expect([severity.element.value, note.element.value]).toEqual(['low', 'second'])
  })

  it('update the bound value, keeping an option’s type', async () => {
    const wrapper = mountForm()
    await wrapper.get('#severity').setValue('low')
    await wrapper.get('#limit').setValue('50')
    await wrapper.get('#note').setValue('typed')

    expect(wrapper.vm.severity).toBe('low')
    expect(wrapper.vm.limit).toBe(50)
    expect(wrapper.vm.note).toBe('typed')
  })

  it('pass attributes and classes to the element', () => {
    const wrapper = mountForm()

    expect(wrapper.get('#severity').attributes('aria-describedby')).toBe('hint')
    expect(wrapper.get('#severity').classes()).toContain('w-36')
    expect(wrapper.get('#severity').classes()).not.toContain('w-full')
    expect(wrapper.get('#note').attributes()).toMatchObject({ rows: '4', 'aria-invalid': 'true' })
  })
})
