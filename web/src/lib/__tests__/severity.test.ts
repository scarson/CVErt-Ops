// ABOUTME: Tests for the severity levels and their colors.
// ABOUTME: Works out each contrast from the color values of Tailwind and of the app's two themes.

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it, expect } from 'vitest'
import { severityBadgeClass, severityLevel, severityTextClass, type SeverityLevel } from '@/lib/severity'

type Rgb = [number, number, number]

const read = (file: string) => readFileSync(path.resolve(import.meta.dirname, '../../..', file), 'utf8')
const palette = read('node_modules/tailwindcss/theme.css')
const styles = read('src/assets/main.css')
const themes = {
  light: styles.slice(styles.indexOf(':root {'), styles.indexOf('.dark {')),
  dark: styles.slice(styles.indexOf('.dark {'), styles.indexOf('@layer base')),
}
type Theme = keyof typeof themes

function valueOf(css: string, name: string): string {
  const value = new RegExp(`--${name}: ([^;]+);`).exec(css)?.[1]
  if (!value) throw new Error(`no color ${name}`)
  return value
}

// To linear sRGB, as CSS Color 4 defines it, kept within what a screen shows.
function linearRgb(value: string): Rgb {
  if (value === '#fff') return [1, 1, 1]
  if (value === '#000') return [0, 0, 0]
  const match = /^oklch\(([\d.]+)(%?) ([\d.]+) ([\d.]+)\)$/.exec(value)
  if (!match) throw new Error(`cannot read ${value}`)
  const lightness = Number(match[1]) / (match[2] ? 100 : 1)
  const chroma = Number(match[3])
  const hue = (Number(match[4]) * Math.PI) / 180
  const a = chroma * Math.cos(hue)
  const b = chroma * Math.sin(hue)
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3
  return [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ].map((channel) => Math.min(1, Math.max(0, channel))) as Rgb
}

function luminance(color: string, theme: Theme): number {
  const inTheme = themes[theme].includes(`--${color}: `)
  const [r, g, b] = linearRgb(inTheme ? valueOf(themes[theme], color) : valueOf(palette, `color-${color}`))
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrast(color: string, behind: string, theme: Theme): number {
  const [darker, lighter] = [luminance(color, theme), luminance(behind, theme)].sort((x, y) => x - y)
  return (lighter! + 0.05) / (darker! + 0.05)
}

// The color a class list gives a property in a theme.
function colorOf(classes: string, property: 'bg' | 'text', theme: Theme): string {
  const names = classes.split(' ')
  const own = names.find((name) => name.startsWith(`${property}-`))
  const dark = theme === 'dark' && names.find((name) => name.startsWith(`dark:${property}-`))
  return (dark || own)!.slice((dark || own)!.indexOf(`${property}-`) + property.length + 1)
}

const LEVELS: (SeverityLevel | undefined)[] = ['critical', 'high', 'medium', 'low', undefined]

describe('severityLevel', () => {
  it.each([
    ['critical', 'critical'],
    ['HIGH', 'high'],
    ['Medium', 'medium'],
    ['low', 'low'],
    ['none', undefined],
    ['constructor', undefined],
    ['', undefined],
    [undefined, undefined],
  ])('reads %s as %s', (severity, level) => {
    expect(severityLevel(severity)).toBe(level)
  })
})

describe.each(['light', 'dark'] as const)('severity colors in the %s theme', (theme) => {
  it.each(LEVELS)('of a %s badge can be read', (level) => {
    const classes = severityBadgeClass(level)
    expect(contrast(colorOf(classes, 'text', theme), colorOf(classes, 'bg', theme), theme)).toBeGreaterThanOrEqual(4.5)
  })

  it.each(LEVELS)('of %s as text can be read on a card and on the page', (level) => {
    const color = colorOf(severityTextClass(level), 'text', theme)
    expect(contrast(color, 'card', theme)).toBeGreaterThanOrEqual(4.5)
    expect(contrast(color, 'background', theme)).toBeGreaterThanOrEqual(4.5)
  })

  it('tell every level from the others', () => {
    expect(new Set(LEVELS.map((level) => colorOf(severityBadgeClass(level), 'bg', theme))).size).toBe(LEVELS.length)
    expect(new Set(LEVELS.map((level) => colorOf(severityTextClass(level), 'text', theme))).size).toBe(LEVELS.length)
  })
})
