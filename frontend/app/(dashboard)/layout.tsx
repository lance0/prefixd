import { RequireAuth } from "@/components/require-auth"
import { WebSocketProvider } from "@/components/websocket-provider"
import { ErrorBoundary } from "@/components/error-boundary"
import { Shell } from "@/components/dashboard/shell"

// One shell for every dashboard route: it stays mounted across navigation,
// and a page error renders inside the chrome instead of replacing it.
export default function DashboardGroupLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <RequireAuth>
      <WebSocketProvider>
        <Shell>
          <ErrorBoundary>
            {children}
          </ErrorBoundary>
        </Shell>
      </WebSocketProvider>
    </RequireAuth>
  )
}
