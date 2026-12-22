"use client"

import { createContext, useContext, type ReactNode } from "react"
import { useNow, type NowView } from "@/hooks/use-now"

const NowContext = createContext<NowView>({ status: "loading", rules: [], waiting: [], attacks: "loading" })

/** Works the live rules out once a second for the menu, the news and the page together. */
export function NowProvider({ children }: { children: ReactNode }) {
  return <NowContext.Provider value={useNow()}>{children}</NowContext.Provider>
}

export const useNowView = () => useContext(NowContext)
