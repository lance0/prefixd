"use client"

import type { ReactNode } from "react"
import { Toast as ToastPrimitive } from "@base-ui/react/toast"
import { X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

const manager = ToastPrimitive.createToastManager<{ brief?: boolean }>()

export interface ToastOptions {
  /** What the message is about; its title if left out. A newer message about it takes the place of the older one. */
  subject?: string
  description?: ReactNode
  /** The message goes away with a click, unless it `stays` to report on the same thing again. */
  action?: { label: string; onClick: () => void; stays?: boolean }
  /** One low line that goes away by itself after 5 seconds, even when it reports a problem. For news that is also on the page. */
  brief?: boolean
}

type ToastType = "success" | "info" | "warning" | "error"

/** A failure or an outcome nobody knows stays until it is dismissed, and is announced at once. */
function show(type: ToastType, title: string, { subject, description, action, brief }: ToastOptions = {}) {
  const id = subject ?? title
  const stays = !brief && (type === "warning" || type === "error")

  manager.add({
    id,
    type,
    title,
    description,
    data: { brief },
    timeout: stays ? 0 : 5000,
    priority: stays ? "high" : "low",
    actionProps: action && {
      children: action.label,
      onClick: () => {
        if (!action.stays) manager.close(id)
        action.onClick()
      },
    },
  })
}

export const toast = {
  success: (title: string, options?: ToastOptions) => show("success", title, options),
  info: (title: string, options?: ToastOptions) => show("info", title, options),
  warning: (title: string, options?: ToastOptions) => show("warning", title, options),
  error: (title: string, options?: ToastOptions) => show("error", title, options),
  dismiss: (subject: string) => manager.close(subject),
}

function ToastList() {
  const { toasts } = ToastPrimitive.useToastManager<{ brief?: boolean }>()

  return toasts.map((item) => (
    <ToastPrimitive.Root
      key={item.id}
      toast={item}
      // A message is not a dialog: nothing waits for it, and shortcuts go on working.
      role="group"
      aria-modal={undefined}
      // Base UI announces an urgent message in a separate alert and hides this one, with its buttons, from
      // screen readers. Keep the buttons in reach and only leave out the second announcement.
      aria-hidden={false}
      aria-live={item.priority === "high" ? "off" : undefined}
      data-slot="toast"
      className={cn("rounded-lg bg-popover text-sm text-popover-foreground shadow-lg ring-1 ring-foreground/10 data-ending-style:opacity-0 data-limited:hidden motion-safe:transition-opacity", item.data?.brief ? "py-1.5 pr-1.5 pl-4" : "p-3 pl-4")}
    >
      <ToastPrimitive.Content className={cn("flex gap-3", item.data?.brief ? "items-center" : "items-start")}>
        <div className={cn("min-w-0 flex-1 wrap-anywhere", item.data?.brief ? "flex flex-wrap items-baseline gap-x-2" : "py-1")}>
          <ToastPrimitive.Title
            render={<p />}
            className={cn("font-medium", item.type === "error" && "text-destructive", item.type === "warning" && "text-warning")}
          />
          <ToastPrimitive.Description className="text-sm text-muted-foreground" />
        </div>
        <div className="flex shrink-0 gap-1">
          <ToastPrimitive.Action render={<Button variant="outline" size="sm" />} />
          <ToastPrimitive.Close aria-hidden={false} aria-label="Dismiss" render={<Button variant="ghost" size="icon-sm" className="text-muted-foreground" />}><X /></ToastPrimitive.Close>
        </div>
      </ToastPrimitive.Content>
    </ToastPrimitive.Root>
  ))
}

/** Where messages appear: at the bottom right, and on a phone in the same place. */
export function Toaster() {
  return (
    <ToastPrimitive.Provider toastManager={manager}>
      <ToastPrimitive.Portal>
        <ToastPrimitive.Viewport className="fixed right-6 bottom-6 z-60 flex w-[min(392px,100%-32px)] flex-col gap-2 max-md:right-4 max-md:bottom-[calc(env(safe-area-inset-bottom)+16px)]">
          <ToastList />
        </ToastPrimitive.Viewport>
      </ToastPrimitive.Portal>
    </ToastPrimitive.Provider>
  )
}
