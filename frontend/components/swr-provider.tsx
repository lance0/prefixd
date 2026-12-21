"use client"

import { SWRConfig } from "swr"
import { isAuthenticationFailure } from "@/lib/api"

export function SWRProvider({ children }: { children: React.ReactNode }) {
  return (
    <SWRConfig
      value={{
        revalidateOnFocus: true,
        revalidateOnReconnect: true,
        dedupingInterval: 2000,
        errorRetryCount: 3,
        onErrorRetry: (error, _key, _config, revalidate, { retryCount }) => {
          // Don't retry on a coded 401 credential failure; let auth-expired handle redirect
          if (isAuthenticationFailure(error)) return

          // Default retry with exponential backoff for other errors
          if (retryCount >= 3) return
          setTimeout(() => revalidate({ retryCount }), 5000 * 2 ** retryCount)
        },
        onError: (error) => {
          if (!isAuthenticationFailure(error)) {
            console.error("SWR Error:", error)
          }
        },
      }}
    >
      {children}
    </SWRConfig>
  )
}
