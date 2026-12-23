import { useLayoutEffect, useState, type ReactElement, type ReactNode } from "react"
import { act, fireEvent, render, screen, within } from "@testing-library/react"
import { AppRouterContext, type AppRouterInstance } from "next/dist/shared/lib/app-router-context.shared-runtime"
import { PathnameContext, SearchParamsContext } from "next/dist/shared/lib/hooks-client-context.shared-runtime"
import { Toaster } from "@/components/ui/toast"
import { SWRConfig, useSWRConfig, type ScopedMutator, type SWRConfiguration } from "swr"
import { afterEach, beforeEach, vi } from "vitest"
import { AuthProvider } from "@/hooks/use-auth"
import { resetControllerClock } from "@/lib/controller-clock"
import { resetApiReceipt } from "@/lib/freshness"
import type { Operator, OperatorResponse } from "@/lib/auth"

/** One request the dashboard sent to the controller, relative to the `/api/prefixd` proxy. */
export interface ApiRequest {
  method: string
  path: string
  query: URLSearchParams
  body: string | null
}

export type ApiHandler = (request: ApiRequest) => Response | Promise<Response>

export function json<T>(data: T, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } })
}

export function failure(status: number, message = "fake controller failure"): Response {
  return new Response(message, { status })
}

export interface Deferred<T> {
  promise: Promise<T>
  resolve: (value: T) => void
  reject: (reason: Error) => void
}

/** Confirm the open save-review dialog. */
export function confirmSaveReview(name: string | RegExp = /^(Save changes|Save switch to observe)$/) {
  const dialog = screen.getAllByRole("dialog").at(-1)

  if (!dialog) throw new Error("expected a save review dialog")

  fireEvent.click(within(dialog).getByRole("button", { name }))
}

export function deferred<T>(): Deferred<T> {
  const { promise, resolve, reject } = Promise.withResolvers<T>()

  return { promise, resolve, reject }
}

/** Route AbortSignal.timeout through the fake timer clock in Node/jsdom. */
export function timeoutWithTestClock() {
  return vi.spyOn(AbortSignal, "timeout").mockImplementation((milliseconds) => {
    const controller = new AbortController()

    setTimeout(() => controller.abort(new DOMException("The operation timed out.", "TimeoutError")), milliseconds)

    return controller.signal
  })
}

/**
 * A scripted controller behind the dashboard's real fetch path. Routes are keyed by
 * method and path ("GET /v1/health"); an unrouted request answers 404 like a missing
 * resource. Requests still pending when a test ends are aborted, so nothing leaks into
 * the next test through the API client's in-flight request cache.
 */
export interface FakeController {
  /** Every request received, in order. */
  requests: ApiRequest[]
  route: (method: string, path: string, handler: ApiHandler) => void
  /** Requests received for one route. */
  calls: (method: string, path: string) => ApiRequest[]
}

export function useFakeController(): FakeController {
  let routes = new Map<string, ApiHandler>()
  let aborted = new AbortController()

  const controller: FakeController = {
    requests: [],
    route: (method, path, handler) => { routes.set(`${method} ${path}`, handler) },
    calls: (method, path) => controller.requests.filter((r) => r.method === method && r.path === path),
  }

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input), "http://dashboard.test")
    const method = init?.method ?? "GET"
    const path = url.pathname.replace(/^\/api\/prefixd/, "")
    const request: ApiRequest = { method, path, query: url.searchParams, body: init?.body ? String(init.body) : null }
    controller.requests.push(request)

    // A deferred refresh can start after its test ended; left pending, it would answer the next test's read.
    if (aborted.signal.aborted) throw new DOMException("test ended", "AbortError")
    const handler = routes.get(`${method} ${path}`)

    if (!handler) return failure(404, `no fake route for ${method} ${path}`)
    const callerSignal = init?.signal

    if (callerSignal?.aborted) throw callerSignal.reason ?? new DOMException("request aborted", "AbortError")
    const abortSignals: [AbortSignal, string][] = [[aborted.signal, "test ended"]]

    if (callerSignal) abortSignals.push([callerSignal, "request aborted"])
    const cleanups: (() => void)[] = []

    const aborts = abortSignals.map(([signal, message]) => {
      const { promise, reject } = Promise.withResolvers<never>()
      const onAbort = () => reject(signal.reason ?? new DOMException(message, "AbortError"))

      signal.addEventListener("abort", onAbort, { once: true })
      cleanups.push(() => signal.removeEventListener("abort", onAbort))

      return promise
    })

    try {
      return await Promise.race([handler(request), ...aborts])
    } finally {
      for (const cleanup of cleanups) cleanup()
    }
  }

  beforeEach(() => {
    routes = new Map()
    aborted = new AbortController()
    controller.requests = []
    // API receipt is module-wide like the request cache; each test starts with no response.
    resetApiReceipt()
    resetControllerClock()
    // A plain function, not a spy, so a test file resetting its own mocks cannot strip the fake.
    vi.stubGlobal("fetch", fakeFetch)
  })

  afterEach(async () => {
    aborted.abort()
    // Let aborted requests settle and leave the API client's request cache.
    await act(async () => {})
    vi.unstubAllGlobals()
  })

  return controller
}

/** Finds a message where people see it. An urgent one is also in a hidden alert that announces it. */
export const inToast = { selector: "[data-slot='toast'] *" }

/** Lets settled responses reach React: resolved fetches, SWR updates and effects. */
export async function settle() {
  await act(async () => {})
}

export function operatorResponse(role: Operator["role"], username = "alice"): OperatorResponse {
  return { operator_id: `${username}-id`, username, role }
}

/** Routes the session endpoints: an auth mode from /v1/health and the signed-in operator, if any. */
export function signIn(controller: FakeController, authMode: string, operator: OperatorResponse | null) {
  controller.route("GET", "/v1/health", () => json({ status: "ok", version: "test", auth_mode: authMode }))
  controller.route("GET", "/v1/auth/me", () => operator ? json(operator) : failure(401, "unauthorized"))
}

export interface RouterSpies extends AppRouterInstance {
  push: ReturnType<typeof vi.fn<AppRouterInstance["push"]>>
  replace: ReturnType<typeof vi.fn<AppRouterInstance["replace"]>>
  back: ReturnType<typeof vi.fn<AppRouterInstance["back"]>>
}

export function routerSpies(): RouterSpies {
  return {
    back: vi.fn(), forward: vi.fn(), refresh: vi.fn(), push: vi.fn(), replace: vi.fn(), prefetch: vi.fn(), bfcacheId: "test",
  }
}

export interface AppOptions {
  /** Current route; the query string feeds useSearchParams. */
  url?: string
  router?: RouterSpies
  /** Render without the AuthProvider, for trees that do not read the session. */
  withoutAuth?: boolean
  /** Replay mount effects at the React root, including the app providers. */
  reactStrictMode?: boolean
  /** Called when SWR discards a superseded request, so tests can wait for it to settle. */
  onDiscarded?: (key: string) => void
}

export interface AppHandles {
  router: RouterSpies
  /** The SWR mutator scoped to this render's cache. */
  mutate: () => ScopedMutator
}

function MutatorProbe({ onMutator }: { onMutator: (mutate: ScopedMutator) => void }) {
  onMutator(useSWRConfig().mutate)

  return null
}

export interface AppWrapper {
  wrapper: (props: { children: ReactNode }) => ReactElement
  handles: AppHandles
}

/**
 * The address of the page as Next.js gives it to components, which follows
 * `history.pushState`, `replaceState` and Back. The test's own address changes too.
 */
function useAddress(start: URL): URL {
  const [address, setAddress] = useState(start)

  useLayoutEffect(() => {
    const read = () => setAddress(new URL(window.location.href))
    const { pushState, replaceState } = window.history

    replaceState.call(window.history, null, "", `${start.pathname}${start.search}${start.hash}`)
    window.history.pushState = (...change) => { pushState.apply(window.history, change); read() }
    window.history.replaceState = (...change) => { replaceState.apply(window.history, change); read() }
    window.addEventListener("popstate", read)

    return () => {
      Object.assign(window.history, { pushState, replaceState })
      window.removeEventListener("popstate", read)
    }
  }, [start])

  return address
}

/** Wraps a dashboard tree in the providers the app shell supplies: router, SWR cache, auth and toasts. */
export function appWrapper(options: AppOptions = {}): AppWrapper {
  const url = new URL(options.url ?? "/", "http://dashboard.test")
  const router = options.router ?? routerSpies()
  const cache = new Map()

  const swrConfig: SWRConfiguration = {
    provider: () => cache,
    dedupingInterval: 0,
    focusThrottleInterval: 0,
    shouldRetryOnError: false,
  }

  if (options.onDiscarded) swrConfig.onDiscarded = options.onDiscarded

  let mutator: ScopedMutator | null = null

  const handles: AppHandles = {
    router,
    mutate: () => {
      if (!mutator) throw new Error("render the app before using its mutator")

      return mutator
    },
  }

  function Wrapper({ children }: { children: ReactNode }) {
    const { pathname, searchParams } = useAddress(url)
    const tree = options.withoutAuth ? children : <AuthProvider>{children}</AuthProvider>

    return (
      <AppRouterContext.Provider value={router}>
        <PathnameContext.Provider value={pathname}>
          <SearchParamsContext.Provider value={searchParams}>
            <SWRConfig value={swrConfig}>
              <MutatorProbe onMutator={(m) => { mutator = m }} />
              {tree}
              <Toaster />
            </SWRConfig>
          </SearchParamsContext.Provider>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>
    )
  }

  return { wrapper: Wrapper, handles }
}

/** Renders a dashboard tree inside the app providers. */
export function renderApp(ui: ReactElement, options: AppOptions = {}) {
  const { wrapper, handles } = appWrapper(options)

  return { ...render(ui, { wrapper, reactStrictMode: options.reactStrictMode }), ...handles }
}
