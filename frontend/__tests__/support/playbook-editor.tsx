import { fireEvent, screen } from "@testing-library/react"
import { PlaybookEditor, type EditorProps } from "@/components/dashboard/playbook-editor"
import type { ConfigCustomer } from "@/lib/api"
import { renderApp } from "./fake-controller"
import { itemButton, windowWidth } from "./list-page"

type Options = Omit<EditorProps, "saving"> & { customers?: ConfigCustomer[] }

/** The form alone, with its details beside the list. */
export function renderEditor({ playbooks, ...options }: Options) {
  windowWidth(1440)

  return renderApp(
    <PlaybookEditor playbooks={playbooks} loaded={{ playbooks, total_playbooks: playbooks.length, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }} saving={false} {...options} />,
    { url: "/config" },
  )
}

/** Waits for the list, which has its details beside it. */
export async function findPlaybooks() {
  await screen.findByRole("list", { name: /^Playbooks/ })
}

/** Opens the details of a playbook. */
export function openPlaybook(name: string) {
  fireEvent.click(itemButton(name))
}

export function editPlaybook(name: string) {
  openPlaybook(name)
  fireEvent.click(screen.getByRole("button", { name: `Edit playbook ${name}` }))
}
