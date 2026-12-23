import { DEFAULT_REQUEST_TIMEOUT_MS, isRecord, isText, type JsonValue } from "./api"

// Use relative URL to proxy through Next.js API route
const API_BASE = "/api/prefixd"

export type OperatorRole = "admin" | "operator" | "viewer"

export interface Operator {
  id: string
  username: string
  role: OperatorRole
  /** A directory user's name. The issuer may let users choose it, so show the username beside it. */
  displayName?: string
}

export interface LoginRequest {
  username: string
  password: string
}

/** Wire shape of /v1/auth/login and /v1/auth/me responses (flat, snake_case). */
export interface OperatorResponse {
  operator_id: string
  username: string
  role: OperatorRole
  display_name?: string
}

export interface AuthState {
  operator: Operator | null
  isLoading: boolean
  isAuthenticated: boolean
}

const UNREACHABLE = "Can't reach the controller. Check your connection and try again."
const INVALID_CREDENTIALS = "Invalid username or password"

/** The parsed body, or undefined when it is not JSON. */
function parseJson(text: string): JsonValue | undefined {
  try {
    // SAFETY: JSON.parse yields only JSON values; callers check each field before use.
    return JSON.parse(text) as JsonValue
  } catch {
    return undefined
  }
}

export async function login(credentials: LoginRequest): Promise<Operator> {
  let res: Response
  let text: string

  try {
    res = await fetch(`${API_BASE}/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include", // Send cookies
      body: JSON.stringify(credentials),
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    })
  } catch (error) {
    throw new Error(UNREACHABLE, { cause: error })
  }

  // The controller already refused the credentials; a stalled or broken body must not hide that.
  if (res.status === 401) {
    throw new Error(INVALID_CREDENTIALS)
  }

  // The body read is transport too: the connection can drop after the headers arrive.
  try {
    text = await res.text()
  } catch (error) {
    throw new Error(UNREACHABLE, { cause: error })
  }

  const body = parseJson(text)
  const fallback = `Sign-in failed (HTTP ${res.status}). Try again.`

  if (!res.ok) {
    const code = isRecord(body) && isText(body.code) ? body.code : undefined

    // The controller refuses a malformed or reserved username, or an empty or
    // over-long password, before lookup; the same input can never succeed.
    if (code === "validation_failed") {
      throw new Error(INVALID_CREDENTIALS)
    }

    if (code === "rate_limited") {
      throw new Error("Too many sign-in attempts. Wait a moment, then try again.")
    }

    if (code === "lookup_unavailable") {
      throw new Error("Can't reach the sign-in store. Check the controller status and try again.")
    }

    if (code === "storage_unavailable") {
      throw new Error("Couldn't confirm your session. Reload to see whether you're signed in, then try again.")
    }

    // Set only by the dashboard proxy when the controller did not answer.
    if (code === "upstream_unreachable") {
      throw new Error(UNREACHABLE)
    }

    throw new Error(fallback)
  }

  if (!isRecord(body) || !isText(body.operator_id) || !isText(body.username) || !isText(body.role)) {
    throw new Error(fallback)
  }

  // SAFETY: the controller's documented login role; the dashboard trusts its own controller.
  return { id: body.operator_id, username: body.username, role: body.role as OperatorRole }
}

/** Ends the server session. Throws unless the server confirms it. A 401 is treated as already signed out. */
export async function logout(): Promise<void> {
  const res = await fetch(`${API_BASE}/v1/auth/logout`, {
    method: "POST",
    credentials: "include",
    signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
  })

  if (!res.ok && res.status !== 401) {
    throw new Error(`Sign-out failed with HTTP ${res.status}`)
  }
}

export async function getCurrentUser(): Promise<Operator | null> {
  let res: Response

  try {
    res = await fetch(`${API_BASE}/v1/auth/me`, {
      credentials: "include",
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    })
  } catch (error) {
    throw new Error("Failed to reach the controller", { cause: error })
  }

  // 401, 403 and other client errors leave the dashboard without an operator;
  // 5xx responses are retryable so a slow controller is not treated as sign-out.
  if (!res.ok) {
    if (res.status >= 500) {
      throw new Error(`API error ${res.status}: failed to get current user`)
    }

    return null
  }

  let data: OperatorResponse

  try {
    // SAFETY: the controller answers with the operator; a body without one is refused below.
    data = await res.json() as OperatorResponse
  } catch (error) {
    if (error instanceof SyntaxError) return null

    throw new Error("Failed to reach the controller", { cause: error })
  }

  if (!data?.operator_id) {
    return null
  }

  return { id: data.operator_id, username: data.username, role: data.role, displayName: data.display_name }
}
