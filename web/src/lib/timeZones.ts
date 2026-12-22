// ABOUTME: The time zones a scheduled report can be given, and the one a new report starts with.
// ABOUTME: Zone names are IANA names, which the browser and the API both use.

const UTC = 'UTC'

/** UTC, then every zone the browser knows, and `chosen` even if the browser does not know it. */
export function timeZoneOptions(chosen: string): string[] {
  const zones = new Set([...Intl.supportedValuesOf('timeZone'), chosen])
  zones.delete(UTC)
  return [UTC, ...[...zones].sort()]
}

/** The browser's own zone, or UTC when it cannot tell. */
export function browserTimeZone(): string {
  const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone as string | undefined
  return !zone || zone === 'Etc/Unknown' ? UTC : zone
}
