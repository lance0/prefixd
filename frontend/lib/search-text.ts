/** The controller refuses a longer search or filter. */
export const SEARCH_MAX_BYTES = 256

/** Why the text cannot be searched for, or null. */
export function searchProblem(text: string): string | null {
  if (text.includes("\0")) return "This text has a character that cannot be searched for."

  return new TextEncoder().encode(text).length > SEARCH_MAX_BYTES ? "This text is too long to search for." : null
}

export const isSearchable = (text: string) => searchProblem(text) === null
