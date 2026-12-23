/** In an object, so that a test can take its place. */
export const page = { reload: () => { window.location.reload() } }

/**
 * Loads the page again, but only once the server has it. Otherwise the browser
 * would show its own error page, and at a screen on a wall nobody tries again.
 * `signal` ends the attempt, also when the server has already answered. `before`
 * runs only when the page will load.
 */
export async function reloadWhenUp(signal: AbortSignal, before?: () => void): Promise<boolean> {
  try {
    const answer = await fetch(window.location.href, { cache: "no-store", signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]) })

    if (!answer.ok) return false
    // The answer begins before the page is complete.
    await answer.arrayBuffer()
  } catch {
    return false
  }

  if (signal.aborted) return false
  before?.()
  page.reload()

  return true
}
