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

/** The ADR 040 error code, when the body is JSON with a string `code`. */
async function readErrorCode(res: Response): Promise<string | undefined> {
  try {
    // SAFETY: Response.json yields only JSON values; isRecord and isText check the field.
    const body = await res.json() as JsonValue

    if (!isRecord(body) || !isText(body.code)) return undefined

    return body.code
  } catch {
    return undefined
  }
}

export async function login(credentials: LoginRequest): Promise<Operator> {
  let res: Response

  try {
    res = await fetch(`${API_BASE}/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include", // Send cookies
      body: JSON.stringify(credentials),
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    })
  } catch (cause) {
    throw new Error("Can't reach the controller. Check your connection and try again.", { cause })
  }

  if (!res.ok) {
    if (res.status === 401) {
      throw new Error("Invalid username or password")
    }

    const code = await readErrorCode(res)

    if (code === "rate_limited") {
      throw new Error("Too many sign-in attempts. Wait a moment, then try again.")
    }

    if (code === "lookup_unavailable") {
      throw new Error("Can't reach the sign-in store. Check the controller status and try again.")
    }

    if (code === "storage_unavailable") {
      throw new Error("Signed-in session could not be saved. Check the controller status and try again.")
    }

    throw new Error(`Sign-in failed (HTTP ${res.status}). Try again.`)
  }

  const data: OperatorResponse = await res.json()

  return { id: data.operator_id, username: data.username, role: data.role }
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
    data = await res.json()
  } catch (error) {
    if (error instanceof SyntaxError) return null

    throw new Error("Failed to reach the controller", { cause: error })
  }

  if (!data?.operator_id) {
    return null
  }

  return { id: data.operator_id, username: data.username, role: data.role, displayName: data.display_name }
}
