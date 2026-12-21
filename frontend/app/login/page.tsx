"use client"

import { Suspense, useState, useEffect } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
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
  const { login, isAuthenticated, isLoading: authLoading, isRetrying: authRetrying } = useAuth()
  const { data: health, isLoading: healthLoading } = useHealth()
  const settled = !authLoading && !healthLoading && !!health
  const authDisabled = health?.auth_mode === "none"
  const certificateMode = health?.auth_mode === "mtls"
  const certificateRequired = certificateMode && !isAuthenticated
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
    } catch (err) {
      setSignedIn(false)
      setError(err instanceof Error ? err.message : "Login failed")
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <div className="min-h-dvh flex items-center justify-center bg-background p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="mb-2 flex items-center gap-2.5">
            <span className="flex size-7 items-center justify-center rounded-md bg-primary font-mono text-xs font-semibold text-primary-foreground" aria-hidden="true">P</span>
            <span className="font-semibold">prefixd</span>
          </div>
          <CardTitle>
            <h1 className="text-xl font-semibold">
              {certificateRequired ? "Client certificate required" : "Sign in"}
            </h1>
          </CardTitle>
          <CardDescription>
            {certificateRequired
              ? "This controller authenticates browsers with client certificates."
              : "Use your operator account to manage mitigations."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {ssoError && settled && (
            <div role="alert" className="flex items-center gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
              <AlertCircle className="size-4 shrink-0" aria-hidden="true" />
              {ssoError}
            </div>
          )}
          {showSignedInError ? (
            <>
              <p className="text-sm text-muted-foreground">You are still signed in.</p>
              <Button asChild className="w-full">
                <Link href="/">Continue to the dashboard</Link>
              </Button>
            </>
          ) : !settled || authDisabled || isAuthenticated ? (
            <p role="status" className="text-sm text-muted-foreground">
              {healthLoading || authLoading
                ? "Checking authentication…"
                : !health
                  ? "Unable to determine authentication mode. Reload to try again."
                  : "Opening dashboard…"}
            </p>
          ) : certificateMode ? (
            authRetrying ? (
              <p role="status" className="text-sm text-muted-foreground">
                Unable to verify your client certificate. Retrying…
              </p>
            ) : (
              <div role="alert" className="flex items-start gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
                <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                <span>
                  Present a client certificate trusted by this controller&apos;s CA, then reload this page.
                  Password sign-in is not available in mTLS mode.
                </span>
              </div>
            )
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              {health?.oidc_enabled && (
                <Button asChild variant="outline" className="w-full">
                  <a href="/api/prefixd/v1/auth/oidc/login">Sign in with SSO</a>
                </Button>
              )}
              {/* Mounted empty so screen readers announce the text when it arrives. */}
              <div
                role="alert"
                className={error ? "flex items-center gap-2 p-3 text-sm text-destructive bg-destructive/10 rounded-md" : "sr-only"}
              >
                {error && (
                  <>
                    <AlertCircle className="h-4 w-4" />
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
                    <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                    Signing in…
                  </>
                ) : (
                  "Sign in"
                )}
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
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
