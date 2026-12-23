"use client"

import { useState, useEffect, useCallback, useMemo, useRef, createContext, useContext, type ReactNode } from "react"
import { useRouter } from "next/navigation"
import { apiErrorStatus } from "@/lib/api"
import { isWall } from "@/lib/navigation"
import { type Operator, type LoginRequest, login as apiLogin, logout as apiLogout, getCurrentUser } from "@/lib/auth"

/** Bounded exponential backoff for a session check the controller could not answer. */
const AUTH_RETRY_DELAYS_MS = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000] as const

function retryableAuthFailure(error: Error): boolean {
  const status = apiErrorStatus(error)

  return status === null || status >= 500
}

interface AuthContextValue {
  operator: Operator | null
  isLoading: boolean
  isAuthenticated: boolean
  /** The latest session check could not reach the controller; retries continue with backoff. */
  isRetrying: boolean
  login: (credentials: LoginRequest) => Promise<void>
  logout: () => Promise<void>
  /**
   * Checks the session. Returns who is signed in now, or undefined when nothing confirms it: the
   * controller did not answer, or a newer check or sign-in replaced this one.
   */
  refresh: () => Promise<Operator | null | undefined>
  /** Retry immediately and reset the backoff sequence. */
  retryNow: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [operator, setOperator] = useState<Operator | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [isRetrying, setIsRetrying] = useState(false)
  const router = useRouter()
  const mounted = useRef(false)
  const requestId = useRef(0)
  const retryTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const retryAttempt = useRef(0)
  const refreshRef = useRef<() => Promise<Operator | null | undefined>>(async () => undefined)

  const clearRetry = useCallback(() => {
    if (retryTimer.current !== null) {
      clearTimeout(retryTimer.current)
      retryTimer.current = null
    }
  }, [])

  const scheduleRetry = useCallback(() => {
    if (!mounted.current || retryTimer.current !== null) return

    const delay = AUTH_RETRY_DELAYS_MS[Math.min(retryAttempt.current, AUTH_RETRY_DELAYS_MS.length - 1)]
    retryAttempt.current += 1
    retryTimer.current = setTimeout(() => {
      retryTimer.current = null

      if (mounted.current) void refreshRef.current()
    }, delay)
  }, [])

  const refresh = useCallback(async () => {
    const attempt = ++requestId.current

    try {
      const user = await getCurrentUser()

      if (!mounted.current || attempt !== requestId.current) return undefined

      retryAttempt.current = 0
      clearRetry()
      setIsRetrying(false)
      setOperator(user)

      return user
    } catch (error) {
      if (!mounted.current || attempt !== requestId.current) return undefined

      const failure = error instanceof Error ? error : new Error("Failed to reach the controller")

      if (retryableAuthFailure(failure)) {
        setIsRetrying(true)
        scheduleRetry()
      } else {
        retryAttempt.current = 0
        clearRetry()
        setIsRetrying(false)
        setOperator(null)
      }

      return undefined
    }
  }, [clearRetry, scheduleRetry])

  const retryNow = useCallback(async () => {
    retryAttempt.current = 0
    clearRetry()
    await refreshRef.current()
  }, [clearRetry])

  useEffect(() => {
    refreshRef.current = refresh
  }, [refresh])

  useEffect(() => {
    mounted.current = true
    let active = true

    void refresh().finally(() => {
      if (active) setIsLoading(false)
    })

    return () => {
      active = false
      mounted.current = false
      requestId.current += 1
      clearRetry()
    }
  }, [refresh, clearRetry])

  // Another tab may have signed in as someone else.
  useEffect(() => {
    const check = () => { void refreshRef.current() }

    window.addEventListener("focus", check)

    return () => window.removeEventListener("focus", check)
  }, [])

  useEffect(() => {
    const handleAuthExpired = () => {
      requestId.current += 1
      retryAttempt.current = 0
      clearRetry()
      setIsRetrying(false)
      setOperator(null)

      // The wall says it in letters that can be read from across the room, and stays.
      if (!isWall(window.location.pathname, new URLSearchParams(window.location.search))) router.push("/login")
    }

    window.addEventListener("prefixd:auth-expired", handleAuthExpired)

    return () => window.removeEventListener("prefixd:auth-expired", handleAuthExpired)
  }, [clearRetry, router])

  const login = useCallback(async (credentials: LoginRequest) => {
    const user = await apiLogin(credentials)
    requestId.current += 1
    retryAttempt.current = 0
    clearRetry()
    setIsRetrying(false)
    setOperator(user)
  }, [clearRetry])

  const logout = useCallback(async () => {
    await apiLogout()
    requestId.current += 1
    retryAttempt.current = 0
    clearRetry()
    setIsRetrying(false)
    setOperator(null)
  }, [clearRetry])

  // Memoize context value to prevent unnecessary re-renders (rerender-derived-state)
  const value = useMemo(
    () => ({
      operator,
      isLoading,
      isAuthenticated: Boolean(operator),
      isRetrying,
      login,
      logout,
      refresh,
      retryNow,
    }),
    [operator, isLoading, isRetrying, login, logout, refresh, retryNow]
  )

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const context = useContext(AuthContext)

  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider")
  }

  return context
}
