"use client"

import { createContext, useContext, useEffect, useState } from "react"
import { ThemeProvider as NextThemesProvider, type ThemeProviderProps } from "next-themes"

const ForceTheme = createContext((_theme: string | undefined) => {})

export function ThemeProvider({ children, ...props }: ThemeProviderProps) {
  const [forced, setForced] = useState<string>()

  return (
    <ForceTheme value={setForced}>
      <NextThemesProvider {...props} forcedTheme={forced}>{children}</NextThemesProvider>
    </ForceTheme>
  )
}

/** Shows this theme while the component is there, without a change to the one that the browser remembers. */
export function useForcedTheme(theme: string | undefined) {
  const force = useContext(ForceTheme)

  useEffect(() => {
    force(theme)

    return () => force(undefined)
  }, [theme, force])
}
