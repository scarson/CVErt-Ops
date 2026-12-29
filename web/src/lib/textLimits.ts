// ABOUTME: The most characters the server takes in the texts of the forms, and the message for a longer one.
// ABOUTME: A value that must arrive whole, such as a secret, gets the message; a description's input just stops.

export const MAX_DESCRIPTION = 1000
export const MAX_SEARCH = 1000
export const MAX_PACKAGE_NAME = 255
export const MAX_PACKAGE_VERSION = 256
export const MAX_CPE = 512
export const MAX_URL = 2048
export const MAX_CLIENT_ID = 255
export const MAX_CLIENT_SECRET = 1024

/** Whether value has more characters than limit, counted as the server does. */
export function isTooLong(value: string, limit: number): boolean {
  // A string has at least as many code units as characters.
  return value.length > limit && Array.from(value).length > limit
}

export function tooLongMessage(limit: number): string {
  return `Use at most ${limit} characters.`
}
