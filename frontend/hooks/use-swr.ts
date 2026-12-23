"use client"

import useUntypedSWR, { type Key, type SWRConfiguration, type SWRResponse } from "swr"

/** `useSWR` as it is, but a failure is an `Error` instead of `any`. Every request in lib/api.ts and lib/auth.ts fails with one. */
export const useSWR: <Data>(key: Key, fetcher: (() => Promise<Data>) | null, options?: SWRConfiguration<Data, Error>) => SWRResponse<Data, Error> = useUntypedSWR
