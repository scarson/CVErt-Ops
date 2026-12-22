// ABOUTME: The severity levels of a CVE and the colors each is shown in, as a badge or as text.
// ABOUTME: Every text has a contrast of at least 4.5:1 to what is behind it, in the light and the dark theme.

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low'

/** The level a severity names. Feeds send it in any case, and some send none. */
export function severityLevel(severity: string | undefined): SeverityLevel | undefined {
  const level = severity?.toLowerCase()
  return level !== undefined && Object.hasOwn(BADGE_CLASSES, level) ? (level as SeverityLevel) : undefined
}

// The levels differ in lightness as well as in hue, for those who cannot tell the hues apart.
const BADGE_CLASSES: Record<SeverityLevel, string> = {
  critical: 'bg-red-700 text-white border-red-700',
  high: 'bg-orange-400 text-black border-orange-400',
  medium: 'bg-yellow-300 text-black border-yellow-300',
  low: 'bg-green-100 text-green-900 border-green-700',
}

const TEXT_CLASSES: Record<SeverityLevel, string> = {
  critical: 'text-red-700 dark:text-red-400',
  high: 'text-orange-700 dark:text-orange-400',
  medium: 'text-yellow-700 dark:text-yellow-400',
  low: 'text-green-700 dark:text-green-400',
}

export function severityBadgeClass(level: SeverityLevel | undefined): string {
  return level ? BADGE_CLASSES[level] : 'bg-muted text-foreground border-border'
}

/** For text on a card or on the page. */
export function severityTextClass(level: SeverityLevel | undefined): string {
  return level ? TEXT_CLASSES[level] : 'text-foreground'
}
