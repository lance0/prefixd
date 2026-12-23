"use client"

import { useState } from "react"
import { EditorDialog, TextField } from "@/components/dashboard/correlation/editor-dialog"
import { Choice } from "@/components/dashboard/form-parts"
import { ROLES, type Role } from "@/lib/access"
import { changePassword, createOperator, requestOutcomeUnknown, type OperatorInfo } from "@/lib/api"

const MIN_PASSWORD = 8
const NAME_ERRORS = [[/username/i, "username"], [/password/i, "password"]] as const
const PASSWORD_ERRORS = [[/current password/i, "current"], [/password/i, "password"]] as const

interface AccountDialogProps {
  onDone: (name: string) => Promise<void>
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

/** What `EditorDialog` has for forms that share a draft with others. */
const ALONE = { saveBlocked: false, notice: null, alerts: () => null, onChange: () => {} }

const tooShort = (password: string) => (password !== "" && password.length < MIN_PASSWORD ? `At least ${MIN_PASSWORD} characters.` : undefined)

/** A lost answer is no refusal: it says what to look at instead. */
const orLost = (words: string) => (error: Error) => { throw requestOutcomeUnknown(error) ? new Error(words) : error }

/** A new local account. `refresh` reads the list again when an answer got lost. */
export function AddPersonDialog({ onDone, refresh, ...props }: AccountDialogProps & { refresh: () => void }) {
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [role, setRole] = useState<Role>("operator")
  const [busy, setBusy] = useState(false)
  const name = username.trim()

  const save = async () => {
    setBusy(true)

    try {
      await createOperator(name, password, role).catch(orLost("The answer got lost, so the account may be there already. Close this and look at the list before you try again."))
    } catch (error) {
      // Also a refused name can mean that somebody else just added it.
      refresh()
      throw error
    } finally {
      setBusy(false)
    }

    await onDone(name)

    return true
  }

  return (
    <EditorDialog
      {...ALONE}
      {...props}
      title="Add a person"
      draft={null}
      typed={`${username}\n${password}\n${role}`}
      errors={[]}
      needed={[...(name === "" ? ["a username"] : []), ...(password.trim() === "" || password.length < MIN_PASSWORD ? [`a password of at least ${MIN_PASSWORD} characters`] : [])]}
      patterns={NAME_ERRORS}
      saveLabel="Add"
      busy={busy}
      onSave={save}
    >
      {(errorOf) => (
        <>
          <TextField label="Username" value={username} onChange={setUsername} error={errorOf("username")} />
          <TextField label="Password" secret="new-password" value={password} onChange={setPassword} error={tooShort(password) ?? errorOf("password")} help="Give it to the person yourself. It is not shown again." />
          <Choice legend="Role" value={role} disabled={busy} onChange={setRole} options={ROLES.toReversed().map(({ value, label, lead, sentence }) => ({ value, label, sentence: `${lead}. ${sentence}` }))} />
        </>
      )}
    </EditorDialog>
  )
}

export function PasswordDialog({ person: { operator_id: id, username }, isMe, onDone, ...props }: AccountDialogProps & { person: OperatorInfo; isMe: boolean }) {
  const [current, setCurrent] = useState("")
  const [password, setPassword] = useState("")
  const [busy, setBusy] = useState(false)

  const save = async () => {
    setBusy(true)

    try {
      await changePassword(id, password, isMe ? current : undefined).catch(orLost("The answer got lost, so it may have worked already. Sending it again does no harm."))
    } finally {
      setBusy(false)
    }

    await onDone(username)

    return true
  }

  return (
    <EditorDialog
      {...ALONE}
      {...props}
      title="Change password"
      description={isMe ? "It signs you out everywhere, also here." : <>For <span className="font-medium text-foreground">{username}</span>. It ends every session of this account at once.</>}
      draft={null}
      typed={`${current}\n${password}`}
      errors={[]}
      needed={[...(isMe && current.trim() === "" ? ["your current password"] : []), ...(password.trim() === "" || password.length < MIN_PASSWORD ? [`a new one of at least ${MIN_PASSWORD} characters`] : [])]}
      patterns={PASSWORD_ERRORS}
      saveLabel="Change password"
      busy={busy}
      onSave={save}
    >
      {(errorOf) => (
        <>
          {isMe ? <TextField label="Current password" secret="current-password" value={current} onChange={setCurrent} error={errorOf("current")} /> : null}
          <TextField label="New password" secret="new-password" value={password} onChange={setPassword} error={tooShort(password) ?? errorOf("password")} />
        </>
      )}
    </EditorDialog>
  )
}
