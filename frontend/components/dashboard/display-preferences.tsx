"use client"

import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { useTimeZone } from "@/components/time-zone-provider"
import { useSingleKeyShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { DISPLAY_TIME_ZONES } from "@/lib/format"

export function DisplayPreferencesPanel() {
  const { timeZone, setTimeZone, notice } = useTimeZone()
  const [singleKeys, setSingleKeys] = useSingleKeyShortcuts()

  return (
    <section className="space-y-2" aria-labelledby="display-preferences-heading">
      <h2 id="display-preferences-heading" className="text-sm font-medium text-balance">Display</h2>
      <Label htmlFor="display-timezone">Display timezone</Label>
      <NativeSelect
        id="display-timezone"
        className="w-full"
        value={timeZone}
        onChange={(event) => setTimeZone(event.target.value)}
      >
        {DISPLAY_TIME_ZONES.map(zone => <NativeSelectOption key={zone} value={zone}>{zone}</NativeSelectOption>)}
      </NativeSelect>
      <p className="text-xs text-muted-foreground text-pretty">
        Saved automatically in this browser, across accounts. Changes timestamps, charts and notification quiet hours. API data, UTC exports and expiry stay the same.
      </p>
      <div className="flex items-start gap-2.5 pt-2">
        <Checkbox id="single-key-shortcuts" className="mt-0.5" checked={singleKeys} onCheckedChange={(checked) => setSingleKeys(checked === true)} />
        <div className="min-w-0">
          <Label htmlFor="single-key-shortcuts" className="font-normal">Single-key shortcuts</Label>
          <p className="text-xs text-muted-foreground text-pretty">
            Turn off letter and punctuation shortcuts, including two-key navigation.
            Ctrl+K or Command+K still opens search.
          </p>
        </div>
      </div>
      {notice && <p role="status" className="text-xs text-muted-foreground">{notice}</p>}
    </section>
  )
}
