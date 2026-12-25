"use client"

import { useState } from "react"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from "@/components/ui/dialog"
import { Button } from "@/components/ui/button"
import { toast } from "@/components/ui/toast"
import { copyText } from "@/lib/clipboard"

interface IncidentReportDialogProps {
  markdown: string | null
  /** Its ending says what the text is. */
  filename: string
  title?: string
  description?: string
  open: boolean
  onOpenChange: (open: boolean) => void
  loading?: boolean
  /** Where the focus goes back to. Without it, to what opened the dialog. */
  finalFocus?: () => HTMLElement | null
}

/** A text to pass on: the incident report, or another one. */
export function IncidentReportDialog({
  markdown,
  filename,
  title = "Incident report",
  description = "Markdown for a ticket, chat or email. Times in the report are UTC.",
  open,
  onOpenChange,
  loading,
  finalFocus,
}: IncidentReportDialogProps) {
  const [copied, setCopied] = useState(false)
  const ending = filename.slice(filename.lastIndexOf("."))

  const handleCopy = async () => {
    if (!markdown) return

    if (!(await copyText(markdown))) {
      toast.error("Copy failed — clipboard unavailable", { subject: "copy" })

      return
    }

    setCopied(true)
    toast.success("Copied to clipboard", { subject: "copy" })
    setTimeout(() => setCopied(false), 2000)
  }

  const handleDownload = () => {
    if (!markdown) return
    const blob = new Blob([markdown], { type: `text/${ending === ".md" ? "markdown" : "plain"};charset=utf-8;` })
    const url = URL.createObjectURL(blob)
    const a = document.createElement("a")
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
    toast.success(`Downloaded ${filename}`)
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl" finalFocus={finalFocus}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>

        {loading ? (
          <p role="status" className="py-12 text-center text-muted-foreground">Writing the report…</p>
        ) : markdown ? (
          <pre tabIndex={0} aria-label={title} className="max-h-[50dvh] overflow-auto rounded-md bg-muted p-4 font-mono text-sm wrap-anywhere whitespace-pre-wrap dark:bg-background">
            {markdown}
          </pre>
        ) : (
          <p className="py-12 text-center text-muted-foreground">No report data available.</p>
        )}
        {markdown && !loading ? (
          <DialogFooter>
            <Button onClick={handleCopy} variant="outline">{copied ? "Copied" : "Copy"}</Button>
            <Button onClick={handleDownload}>Download {ending}</Button>
          </DialogFooter>
        ) : null}
      </DialogContent>
    </Dialog>
  )
}
