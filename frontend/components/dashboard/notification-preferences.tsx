"use client"

import { useCallback, useEffect, useState, useId } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { Button } from "@/components/ui/button"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Save } from "lucide-react"
import { ErrorState, LoadingRows } from "@/components/dashboard/states"
import { useNotificationPreferences } from "@/hooks/use-api"
import { useTimeZone } from "@/components/time-zone-provider"
import { serverErrors, updateNotificationPreferences } from "@/lib/api"
import { toast } from "@/components/ui/toast"

// guardrail.rejected is never emitted, so it is not offered.
// mitigation.escalated was removed: the controller omits it when preferences
// are read, refuses it when saved, and the dashboard drops any stale copy.
// config.reloaded matches the WebSocket resync the dashboard asks for when it
// falls behind, not a controller configuration reload.
const REMOVED_EVENT = "mitigation.escalated"

const EVENT_TYPES = [
  { value: "mitigation.created", label: "Rule added", critical: true },
  { value: "mitigation.withdrawn", label: "Rule withdrawn", critical: false },
  { value: "mitigation.expired", label: "Rule expired", critical: false },
  { value: "operations.degraded", label: "Incident opened or changed", critical: true },
  { value: "operations.recovered", label: "Incident resolved", critical: false },
  { value: "config.reloaded", label: "Live updates were missed", critical: false },
] as const

const HOURS = Array.from({ length: 24 }, (_, i) => i)

export function NotificationPreferencesPanel() {
  const id = useId()
  const { timeZone } = useTimeZone()
  const { data, error, isLoading, mutate } = useNotificationPreferences()
  const [mutedEvents, setMutedEvents] = useState<string[]>([])
  const [quietStart, setQuietStart] = useState<number | null>(null)
  const [quietEnd, setQuietEnd] = useState<number | null>(null)
  const [saving, setSaving] = useState(false)
  const [dirty, setDirty] = useState(false)

  useEffect(() => {
    if (data) {
      setMutedEvents(data.muted_events.filter((event) => event !== REMOVED_EVENT))
      setQuietStart(data.quiet_hours_start)
      setQuietEnd(data.quiet_hours_end)
      setDirty(false)
    }
  }, [data])

  const toggleMuted = useCallback((event: string) => {
    setMutedEvents((prev) => {
      const next = prev.includes(event) ? prev.filter((e) => e !== event) : [...prev, event]

      return next
    })
    setDirty(true)
  }, [])

  const handleSave = useCallback(async () => {
    setSaving(true)

    try {
      await updateNotificationPreferences({
        muted_events: mutedEvents,
        quiet_hours_start: quietStart,
        quiet_hours_end: quietEnd,
      })
      await mutate()
      setDirty(false)
      toast.success("Notification preferences saved", { subject: "notifications" })
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error("Failed to save preferences")

      toast.error(serverErrors(error).join("; "), { subject: "notifications" })
    } finally {
      setSaving(false)
    }
  }, [mutedEvents, quietStart, quietEnd, mutate])

  if (isLoading && !error) {
    return <LoadingRows label="Loading notification preferences" rows={3} />
  }

  // Never show defaults for a failed read: saving them would overwrite the stored preferences.
  if (error || !data) {
    return (
      <ErrorState
        title="The notification settings could not be loaded"
        detail="Your saved preferences are unchanged. Retry before editing them."
        onRetry={() => { void mutate() }}
      />
    )
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Messages</CardTitle>
          <p className="text-xs text-muted-foreground">
            What is switched off shows no message. The pages still follow every change.
          </p>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {EVENT_TYPES.map((evt) => {
              const isMuted = mutedEvents.includes(evt.value)

              return (
                <div key={evt.value} className="flex items-center gap-2">
                  <Checkbox
                    checked={!isMuted}
                    onCheckedChange={() => toggleMuted(evt.value)}
                    id={`notif-${evt.value}`}
                  />
                  <Label htmlFor={`notif-${evt.value}`} className="cursor-pointer">
                    {evt.label}
                    {evt.critical && <span className="text-xs text-muted-foreground ml-1">(critical)</span>}
                  </Label>
                </div>
              )
            })}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="wrap-anywhere">Quiet hours ({timeZone})</CardTitle>
          <p className="text-xs text-muted-foreground">
            During quiet hours, only critical news shows: a rule added,
            and an incident opened or changed. What is switched off never shows.
            Quiet hours follow the display timezone, including daylight saving changes.
          </p>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-center gap-2">
            <Label htmlFor={`${id}-quiet-start`} className="sr-only">Quiet hours start ({timeZone})</Label>
            <NativeSelect
              id={`${id}-quiet-start`}
              size="sm"
              className="w-28"
              value={quietStart !== null ? String(quietStart) : "off"}
              onChange={(event) => {
                const v = event.target.value

                if (v === "off") {
                  setQuietStart(null)
                  setQuietEnd(null)
                } else {
                  setQuietStart(Number(v))

                  if (quietEnd === null) setQuietEnd(8)
                }

                setDirty(true)
              }}
            >
              <NativeSelectOption value="off">Off</NativeSelectOption>
              {HOURS.map((h) => (
                <NativeSelectOption key={h} value={String(h)}>{String(h).padStart(2, "0")}:00</NativeSelectOption>
              ))}
            </NativeSelect>
            {quietStart !== null && (
              <>
                <span className="text-xs text-muted-foreground">to</span>
                <Label htmlFor={`${id}-quiet-end`} className="sr-only">Quiet hours end ({timeZone})</Label>
                <NativeSelect
                  id={`${id}-quiet-end`}
                  size="sm"
                  className="w-28"
                  value={quietEnd !== null ? String(quietEnd) : "8"}
                  onChange={(event) => {
                    setQuietEnd(Number(event.target.value))
                    setDirty(true)
                  }}
                >
                  {HOURS.map((h) => (
                    <NativeSelectOption key={h} value={String(h)}>{String(h).padStart(2, "0")}:00</NativeSelectOption>
                  ))}
                </NativeSelect>
              </>
            )}
          </div>
        </CardContent>
      </Card>

      <div className="flex justify-end">
        <Button size="sm" onClick={handleSave} disabled={!dirty || saving}>
          <Save className="h-3.5 w-3.5 mr-1.5" />
          {saving ? "Saving…" : "Save preferences"}
        </Button>
      </div>
    </div>
  )
}
