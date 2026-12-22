export const CONFIG_CONFLICT_COPY = {
  file_changed: {
    title: "This configuration file was edited on disk.",
    description: "Saving is off until the controller reloads the file. Your draft stays here.",
  },
  restart_required: {
    title: "The controller must be restarted to load this configuration.",
    beforeFile: "Restart the controller, or put the alerting configuration in ",
    file: "alerting.yaml",
    afterFile: " and reload. Your draft stays here.",
  },
} as const

export type RemovalConflictReason = keyof typeof CONFIG_CONFLICT_COPY

export function configConflictDescription(reason: RemovalConflictReason): string {
  if (reason === "file_changed") return CONFIG_CONFLICT_COPY.file_changed.description

  const copy = CONFIG_CONFLICT_COPY.restart_required

  return `${copy.beforeFile}${copy.file}${copy.afterFile}`
}
