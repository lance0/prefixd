"use client"

import { createContext, useContext, type ReactNode } from "react"
import { useNow, type NowView } from "@/hooks/use-now"

/** What is known before anything was read. */
const NOTHING_READ: NowView = {
  status: "loading", rules: [], rulesAskedAt: null, waiting: [], refused: [], attacks: "loading", healthIsCurrent: false,
  context: {
    speakerEvidence: { speaker: { state: "loading" }, controllerPop: null, coversRule: () => false },
    health: undefined, freshness: { page: "connecting", rowsAgeMs: null }, now: 0, formatTime: () => "",
  },
}

const NowContext = createContext(NOTHING_READ)

/** Works the live rules out once a second for the menu, the news and the page together. */
export function NowProvider({ children }: { children: ReactNode }) {
  return <NowContext.Provider value={useNow()}>{children}</NowContext.Provider>
}

export const useNowView = () => useContext(NowContext)
