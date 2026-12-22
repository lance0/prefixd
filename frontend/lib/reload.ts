/** In an object, so that a test can take its place. */
export const page = { reload: () => { window.location.reload() } }

/**
 * Loads the page again, but only once the server has it. Otherwise the browser
 * would show its own error page, and at a screen on a wall nobody tries again.
 */
export async function reloadWhenUp(): Promise<boolean> {
  try {
    const answer = await fetch(window.location.href, { cache: "no-store", signal: AbortSignal.timeout(30_000) })

    if (!answer.ok) return false
  } catch {
    return false
  }

  page.reload()

  return true
}
