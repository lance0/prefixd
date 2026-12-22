import { Suspense } from "react"
import { RequireAuth } from "@/components/require-auth"
import { WebSocketProvider } from "@/components/websocket-provider"
import { ErrorBoundary } from "@/components/error-boundary"
import { DashboardFrame } from "@/components/dashboard/frame"
import { Shell } from "@/components/dashboard/shell"

// One shell for every dashboard route: it stays mounted across navigation,
// and a page error renders inside the chrome instead of replacing it.
export default function DashboardGroupLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    // Reading the query string needs a Suspense boundary in a prerendered page.
    <Suspense fallback={null}>
      <DashboardFrame>
        <RequireAuth>
          <WebSocketProvider>
            <Shell>
              <ErrorBoundary>
                {children}
              </ErrorBoundary>
            </Shell>
          </WebSocketProvider>
        </RequireAuth>
      </DashboardFrame>
    </Suspense>
  )
}
