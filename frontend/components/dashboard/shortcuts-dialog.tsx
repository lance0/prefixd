"use client"

import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Kbd } from "@/components/ui/kbd"
import { useSingleKeyShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { usePermissions } from "@/hooks/use-permissions"
import { ALL_PAGES, pagesFor } from "@/lib/navigation"

interface Shortcut {
  keys: string
  does: string
}

function ShortcutList({ title, shortcuts }: { title: string; shortcuts: Shortcut[] }) {
  return (
    <section>
      <h3 className="mb-2 text-sm text-muted-foreground">{title}</h3>
      <dl className="grid grid-cols-[1fr_auto] gap-x-6 gap-y-2">
        {shortcuts.map(({ keys, does }) => (
          <div key={keys} className="contents">
            <dt>{does}</dt>
            <dd className="flex justify-end gap-1">{keys.split(" ").map((key) => <Kbd key={key}>{key}</Kbd>)}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

interface ShortcutsDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Every shortcut that the signed-in role can use. */
export function ShortcutsDialog({ open, onOpenChange }: ShortcutsDialogProps) {
  const permissions = usePermissions()
  const [singleKeys] = useSingleKeyShortcuts()
  const pages = singleKeys ? pagesFor(ALL_PAGES, permissions).flatMap(({ key, label }) => (key ? [{ keys: `g ${key}`, does: label }] : [])) : []

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle>Keyboard shortcuts</DialogTitle></DialogHeader>
        {!singleKeys ? <p className="text-sm text-muted-foreground text-pretty">Single-key shortcuts are off. Turn them on in Preferences.</p> : null}
        {singleKeys ? <ShortcutList title="Press one key, then the other" shortcuts={pages} /> : null}
        <ShortcutList
          title="On Overview and Live"
          shortcuts={[
            ...(singleKeys ? [{ keys: "j k", does: "Next and previous attack or rule" }] : []),
            { keys: "Enter", does: "Open its page" },
            ...(singleKeys && permissions.canWithdraw ? [{ keys: "w", does: "Withdraw the rule" }] : []),
          ]}
        />
        <ShortcutList
          title="Everywhere"
          shortcuts={[
            ...(singleKeys && permissions.canWithdraw ? [{ keys: "n", does: "Add rule" }] : []),
            ...(singleKeys ? [{ keys: "/", does: "Search" }] : []),
            { keys: "⌘K", does: "Search, also Ctrl K" },
            ...(singleKeys ? [{ keys: "?", does: "Keyboard shortcuts" }] : []),
            { keys: "Esc", does: "Close" },
          ]}
        />
      </DialogContent>
    </Dialog>
  )
}
