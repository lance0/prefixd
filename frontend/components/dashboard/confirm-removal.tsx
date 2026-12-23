"use client"

import { useRef, useState, type ReactElement, type ReactNode } from "react"
import { detailsOrTitle } from "@/components/dashboard/details"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"

/** Successful removal can unmount the entire row, including its trigger. */
export function ConfirmRemoval({ trigger, title, children, action, onConfirm }: {
  trigger: ReactElement
  title: string
  children: ReactNode
  action: string
  onConfirm: () => Promise<void>
}) {
  const opener = useRef<HTMLButtonElement>(null)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)

  async function confirm() {
    setBusy(true)

    try {
      await onConfirm()
      setOpen(false)
    } finally {
      setBusy(false)
    }
  }

  return (
    <AlertDialog open={open} onOpenChange={(next, details) => busy ? details.cancel() : setOpen(next)}>
      <AlertDialogTrigger ref={opener} render={trigger} />
      <AlertDialogContent finalFocus={() => opener.current ?? detailsOrTitle()}>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription className="text-pretty">{children}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <Button disabled={busy} onClick={confirm} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
            {action}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
