'use client'

import * as React from 'react'
import { Tooltip as TooltipPrimitive } from '@base-ui/react/tooltip'

import { cn } from '@/lib/utils'

type TooltipState = {
  contentId: string
  open: boolean
}

const TooltipContext = React.createContext<TooltipState | null>(null)

function TooltipProvider({
  delay = 0,
  ...props
}: TooltipPrimitive.Provider.Props) {
  return (
    <TooltipPrimitive.Provider
      data-slot="tooltip-provider"
      delay={delay}
      {...props}
    />
  )
}

function Tooltip({
  open: openProp,
  defaultOpen,
  onOpenChange,
  children,
  ...props
}: TooltipPrimitive.Root.Props) {
  const contentId = React.useId()
  const [uncontrolledOpen, setUncontrolledOpen] = React.useState(defaultOpen ?? false)
  const open = openProp ?? uncontrolledOpen
  const state = React.useMemo(() => ({ contentId, open }), [contentId, open])

  return (
    <TooltipContext.Provider value={state}>
      <TooltipProvider>
        <TooltipPrimitive.Root
          data-slot="tooltip"
          open={openProp}
          defaultOpen={defaultOpen}
          onOpenChange={(nextOpen, details) => {
            onOpenChange?.(nextOpen, details)

            if (!details.isCanceled) setUncontrolledOpen(nextOpen)
          }}
          {...props}
        >
          {children}
        </TooltipPrimitive.Root>
      </TooltipProvider>
    </TooltipContext.Provider>
  )
}

function TooltipTrigger({
  'aria-describedby': ariaDescribedBy,
  ...props
}: TooltipPrimitive.Trigger.Props) {
  const context = React.useContext(TooltipContext)

  const describedBy = [ariaDescribedBy, context?.open ? context.contentId : undefined]
    .filter(Boolean)
    .join(' ') || undefined

  return (
    <TooltipPrimitive.Trigger
      data-slot="tooltip-trigger"
      aria-describedby={describedBy}
      {...props}
    />
  )
}

function TooltipContent({
  className,
  side = 'top',
  sideOffset = 4,
  align = 'center',
  alignOffset = 0,
  children,
  id,
  role = 'tooltip',
  ...props
}: TooltipPrimitive.Popup.Props &
  Pick<
    TooltipPrimitive.Positioner.Props,
    'align' | 'alignOffset' | 'side' | 'sideOffset'
  >) {
  const context = React.useContext(TooltipContext)

  return (
    <TooltipPrimitive.Portal>
      <TooltipPrimitive.Positioner
        align={align}
        alignOffset={alignOffset}
        side={side}
        sideOffset={sideOffset}
        className="isolate z-50"
      >
        <TooltipPrimitive.Popup
          data-slot="tooltip-content"
          id={id ?? context?.contentId}
          role={role}
          className={cn(
            'bg-foreground text-background data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2 z-50 w-fit max-w-xs origin-(--transform-origin) rounded-md px-3 py-1.5 text-xs text-balance',
            className,
          )}
          {...props}
        >
          {children}
          <TooltipPrimitive.Arrow className="bg-foreground fill-foreground z-50 size-2.5 translate-y-[calc(-50%_-_2px)] rotate-45 rounded-[2px] data-[side=bottom]:top-1 data-[side=inline-end]:top-1/2! data-[side=inline-end]:-left-1 data-[side=inline-end]:-translate-y-1/2 data-[side=inline-start]:top-1/2! data-[side=inline-start]:-right-1 data-[side=inline-start]:-translate-y-1/2 data-[side=left]:top-1/2! data-[side=left]:-right-1 data-[side=left]:-translate-y-1/2 data-[side=right]:top-1/2! data-[side=right]:-left-1 data-[side=right]:-translate-y-1/2 data-[side=top]:-bottom-2.5" />
        </TooltipPrimitive.Popup>
      </TooltipPrimitive.Positioner>
    </TooltipPrimitive.Portal>
  )
}

export { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider }
