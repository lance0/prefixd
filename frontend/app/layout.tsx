import type React from "react"
import type { Metadata, Viewport } from "next"
import { Atkinson_Hyperlegible_Next } from "next/font/google"
import "./globals.css"
import { SWRProvider } from "@/components/swr-provider"
import { AuthProvider } from "@/hooks/use-auth"
import { ThemeProvider } from "@/components/theme-provider"
import { Toaster } from "@/components/ui/sonner"
import { TimeZoneProvider } from "@/components/time-zone-provider"

// Downloaded at build time and served by us. It keeps 0 and O, and 1 and l, apart in addresses.
const atkinson = Atkinson_Hyperlegible_Next({
  subsets: ["latin"],
  variable: "--font-atkinson",
})

export const metadata: Metadata = {
  title: "prefixd Dashboard",
  description: "BGP FlowSpec DDoS Mitigation Control Plane",
  icons: {
    icon: [
      {
        url: "/icon-light-32x32.png",
        media: "(prefers-color-scheme: light)",
      },
      {
        url: "/icon-dark-32x32.png",
        media: "(prefers-color-scheme: dark)",
      },
      {
        url: "/icon.svg",
        type: "image/svg+xml",
      },
    ],
    apple: "/apple-icon.png",
  },
}

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  // Match the page background in each theme (globals.css --page).
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#ffffff" },
    { media: "(prefers-color-scheme: dark)", color: "#18211d" },
  ],
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html lang="en" className={`bg-background ${atkinson.variable}`} suppressHydrationWarning>
      <body className="font-sans antialiased">
        <ThemeProvider attribute="class" defaultTheme="dark" enableSystem disableTransitionOnChange>
          <AuthProvider>
            <SWRProvider>
              <TimeZoneProvider>
                {children}
                <Toaster />
              </TimeZoneProvider>
            </SWRProvider>
          </AuthProvider>
        </ThemeProvider>
      </body>
    </html>
  )
}
