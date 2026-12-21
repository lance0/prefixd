"use client"

import { useState } from "react"
import { AlertCircle, Trash2 } from "lucide-react"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { Tag } from "@/components/dashboard/status-pill"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useHealth, useSsoAccounts } from "@/hooks/use-api"
import { useAuth } from "@/hooks/use-auth"
import { deleteSsoAccount, type SsoAccount } from "@/lib/api"
import { MISSING } from "@/lib/format"

const HEADINGS = ["Name", "Audit ID", "Issuer and subject", "First sign-in", "Last sign-in", "State"]

/**
 * Directory accounts and their permanent audit IDs. Rendered only for an Admin session.
 * Without SSO it stays hidden unless accounts from an earlier SSO setup remain.
 */
export function SsoAccountsPanel() {
  const { data: health } = useHealth()
  const { data: accounts, error, isLoading, mutate } = useSsoAccounts()
  const { operator } = useAuth()
  const { formatTime } = useTimeFormat()
  const [deleteError, setDeleteError] = useState(false)

  const handleDelete = async (account: SsoAccount) => {
    setDeleteError(false)

    try {
      await deleteSsoAccount(account.account_id)
    } catch {
      setDeleteError(true)
    }

    await mutate()
  }

  if (!health?.oidc_enabled && !accounts?.length) return null

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Directory accounts</CardTitle>
        <CardDescription className="text-pretty">
          People who signed in with SSO. Their role comes from each sign-in. Match an audit ID here, even after an
          account is deleted. Names come from the identity provider, and users may be able to choose them.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {deleteError && (
          <div role="alert" className="flex items-center gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
            <AlertCircle className="size-4 shrink-0" aria-hidden="true" />
            The account could not be deleted. Check its state below, then try again.
          </div>
        )}
        {isLoading && !error ? (
          <LoadingRows label="Loading directory accounts" rows={3} />
        ) : error ? (
          <ErrorState title="Unable to load directory accounts" detail="Accounts are unchanged; this view could not be refreshed. Retry to reload." onRetry={() => { void mutate() }} />
        ) : accounts && accounts.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm" aria-label="Directory accounts">
              <thead>
                <tr className="border-b border-border">
                  {HEADINGS.map((heading) => (
                    <th key={heading} scope="col" className="h-9 px-2 text-left text-xs font-medium text-muted-foreground">{heading}</th>
                  ))}
                  <th scope="col" className="w-12"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {accounts.map((account) => (
                  <tr key={account.account_id} className="border-b border-border/50 hover:bg-secondary/50">
                    <td className="px-2 py-2 text-foreground">
                      <bdi>{account.display_name ?? MISSING}</bdi>
                      {operator?.id === account.account_id && <span className="ml-2 text-xs text-muted-foreground">(you)</span>}
                    </td>
                    <td className="break-all px-2 py-2 font-mono text-xs">{account.actor}</td>
                    <td className="px-2 py-2 text-xs text-muted-foreground">
                      <div className="break-all">{account.issuer}</div>
                      <div className="break-all font-mono text-foreground"><bdi>{account.subject}</bdi></div>
                    </td>
                    <td className="px-2 py-2 text-xs tabular-nums text-muted-foreground">
                      <time dateTime={account.first_login_at}>{formatTime(account.first_login_at)}</time>
                    </td>
                    <td className="px-2 py-2 text-xs tabular-nums text-muted-foreground">
                      <time dateTime={account.last_login_at}>{formatTime(account.last_login_at)}</time>
                    </td>
                    <td className="px-2 py-2 text-xs">
                      {account.deleted_at ? (
                        <><Tag>Deleted</Tag> <time dateTime={account.deleted_at} className="tabular-nums text-muted-foreground">{formatTime(account.deleted_at)}</time></>
                      ) : (
                        <Tag>Active</Tag>
                      )}
                    </td>
                    <td className="px-2 py-2">
                      {!account.deleted_at && operator?.id !== account.account_id && (
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="size-8 p-0 text-muted-foreground hover:text-destructive"
                              aria-label={`Delete directory account ${account.actor}`}
                            >
                              <Trash2 className="size-4" />
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>Delete directory account?</AlertDialogTitle>
                              <AlertDialogDescription className="text-pretty">
                                This ends every SSO session for <bdi className="font-medium">{account.display_name ?? account.subject}</bdi>{" "}
                                (<span className="break-all font-mono">{account.actor}</span>). It is not a ban: while they still have
                                a mapped group, they can sign in again. Remove their access at the identity provider first. A live
                                event feed that is already open stays open until its session would have ended. API tokens and local
                                accounts they created are not affected.
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>Cancel</AlertDialogCancel>
                              <AlertDialogAction
                                onClick={() => { void handleDelete(account) }}
                                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                              >
                                Delete
                              </AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-md border border-dashed">
            <EmptyState title="No directory accounts" description="An account appears here the first time someone signs in with SSO." />
          </div>
        )}
      </CardContent>
    </Card>
  )
}
