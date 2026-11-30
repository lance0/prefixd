"use client"

import { Bot, User } from "lucide-react"
import { useSsoAccounts } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"

interface ActorBadgeProps {
  type: "system" | "operator" | "detector"
  name: string
}

/** The display name beside a directory actor. Only an Admin session may read it, so nobody else requests it. */
function DirectoryName({ actor }: { actor: string }) {
  const { canManageIdentity } = usePermissions()
  const { data: accounts } = useSsoAccounts(canManageIdentity)
  const name = canManageIdentity ? accounts?.find((account) => account.actor === actor)?.display_name : null

  return name ? <bdi className="text-muted-foreground">({name})</bdi> : null
}

export function ActorBadge({ type, name }: ActorBadgeProps) {
  const Icon = type === "operator" ? User : Bot

  return (
    <span className="inline-flex flex-wrap items-center gap-1.5 text-sm">
      <Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
      <span className="break-all">{name}</span>
      {name.startsWith("oidc:") && <DirectoryName actor={name} />}
    </span>
  )
}
