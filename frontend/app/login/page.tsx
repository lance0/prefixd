"use client"

import { Suspense, useState, useEffect } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Bat } from "@/components/bat"
import { useAuth } from "@/hooks/use-auth"
import { useHealth } from "@/hooks/use-api"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { AlertCircle, Loader2 } from "lucide-react"

/** The controller's fixed SSO error codes. The query value only selects one of these and is never shown. */
const SSO_ERRORS = new Map([
  ["not_enabled", "SSO is not enabled on this controller. Sign in with a local account."],
  ["login_expired", "That SSO sign-in expired or was already used. Start again."],
  ["provider_error", "The identity provider did not complete the sign-in. Try again, or contact its administrator."],
  ["provider_unavailable", "The identity provider could not be used. Try again, or sign in with a local account."],
  ["invalid_response", "The identity provider's response could not be verified. Contact your prefixd administrator."],
  ["no_role", "Your directory account has no prefixd role. Ask your directory administrator for access."],
  ["rate_limited", "Too many sign-in attempts. Wait a moment, then try again."],
  ["internal_error", "prefixd could not complete the SSO sign-in. Try again, or contact your prefixd administrator."],
])

const UNKNOWN_SSO_ERROR = "SSO sign-in failed. Try again."

function LoginForm() {
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [isLoading, setIsLoading] = useState(false)
  const { login, isAuthenticated, isLoading: authLoading } = useAuth()
  const { data: health, error: healthError, isLoading: healthPending, mutate: retryHealth } = useHealth()
  // A retry keeps the last failure on screen instead of announcing it again.
  const healthLoading = healthPending && !healthError
  const apiOnly = health?.auth_mode === "mtls"
  const settled = !apiOnly && !authLoading && !healthLoading && !!health
  const authDisabled = health?.auth_mode === "none"
  const router = useRouter()
  const ssoCode = useSearchParams().get("sso_error")
  const ssoError = ssoCode === null ? null : SSO_ERRORS.get(ssoCode) ?? UNKNOWN_SSO_ERROR
  // A failed SSO attempt leaves an existing session alone. Show why before leaving the page,
  // unless the user has signed in since.
  const [signedIn, setSignedIn] = useState(false)
  const showSignedInError = settled && isAuthenticated && !authDisabled && ssoError !== null && !signedIn

  // Redirect if already authenticated or auth is disabled
  useEffect(() => {
    if (settled && (isAuthenticated || authDisabled) && !showSignedInError) {
      router.push("/")
    }
  }, [settled, isAuthenticated, authDisabled, showSignedInError, router])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setIsLoading(true)

    try {
      setSignedIn(true)
      await login({ username, password })
      router.push("/")
    } catch (error_) {
      setSignedIn(false)
      setError(error_ instanceof Error ? error_.message : "Login failed")
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <main className="min-h-dvh flex items-center justify-center bg-background p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="mb-2 flex items-center gap-2.5">
            <Bat />
            <span className="font-semibold">prefixd</span>
          </div>
          <CardTitle>
            <h1 className="text-xl font-semibold">
              {apiOnly ? "Dashboard unavailable in mTLS mode" : "Sign in"}
            </h1>
          </CardTitle>
          <CardDescription>
            {apiOnly
              ? "mTLS is for API clients. The dashboard server cannot forward your browser’s client certificate."
              : "Sign in with your account."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {ssoError && settled && (
            <div role="alert" className="flex items-center gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
              <AlertCircle className="size-4 shrink-0" aria-hidden="true" />
              {ssoError}
            </div>
          )}
          {apiOnly ? (
            <p role="status" className="text-sm">
              To use the dashboard, ask your administrator to set <code>http.auth.mode</code> to <code>credentials</code>.
            </p>
          ) : showSignedInError ? (
            <>
              <p className="text-sm text-muted-foreground">You are still signed in.</p>
              <Button className="w-full" nativeButton={false} role="link" render={<Link href="/" />}>Continue to the dashboard</Button>
            </>
          ) : !settled || authDisabled || isAuthenticated ? (
            !health && !healthLoading && !authLoading ? (
              <div role="status" className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                <span>How to sign in could not be read.</span>
                <Button variant="outline" size="sm" onClick={() => { void retryHealth() }} disabled={healthPending}>
                  Retry
                </Button>
              </div>
            ) : (
              <p role="status" className="text-sm text-muted-foreground">
                {healthLoading || authLoading ? "Checking authentication…" : "Opening dashboard…"}
              </p>
            )
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              {health?.oidc_enabled && (
                <Button variant="outline" className="w-full" nativeButton={false} role="link" render={<a href="/api/prefixd/v1/auth/oidc/login" />}>Sign in with SSO</Button>
              )}
              {/* Mounted empty so screen readers announce the text when it arrives. */}
              <div
                role="alert"
                className={error ? "flex items-center gap-2 p-3 text-sm text-destructive bg-destructive/10 rounded-md" : "sr-only"}
              >
                {error && (
                  <>
                    <AlertCircle className="h-4 w-4" aria-hidden="true" />
                    {error}
                  </>
                )}
              </div>
              <div className="space-y-2">
                <Label htmlFor="username">Username</Label>
                <Input
                  id="username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  disabled={isLoading}
                  required
                  autoComplete="username"
                  autoFocus
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password">Password</Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={isLoading}
                  required
                  autoComplete="current-password"
                />
              </div>
              <Button type="submit" className="w-full" disabled={isLoading}>
                {isLoading ? (
                  <>
                    <Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />
                    Signing in…
                  </>
                ) : (
                  "Sign in"
                )}
              </Button>
            </form>
          )}
          {!apiOnly && settled && !authDisabled && !isAuthenticated && !showSignedInError ? (
            <p className="text-center text-sm text-muted-foreground">
              <a href="https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#forgotten-password" target="_blank" rel="noopener noreferrer" className="rounded-sm underline underline-offset-4 hover:text-foreground">
                Forgot your password?<span className="sr-only"> (opens in a new tab)</span>
              </a>
            </p>
          ) : null}
        </CardContent>
      </Card>
    </main>
  )
}

export default function LoginPage() {
  // Reading the query string needs a Suspense boundary in a prerendered page.
  return (
    <Suspense fallback={null}>
      <LoginForm />
    </Suspense>
  )
}
