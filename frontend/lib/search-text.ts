/** The controller refuses a longer search or filter. */
export const SEARCH_MAX_BYTES = 256

export function isSearchable(text: string): boolean {
  return !text.includes("\0") && new TextEncoder().encode(text).length <= SEARCH_MAX_BYTES
}
