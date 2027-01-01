import { QueryClient } from '@tanstack/react-query'
import { ApiError, isCancelledRequest } from './api'

export function createQueryClient() {
  return new QueryClient({ defaultOptions: { queries: {
    staleTime: 15_000,
    retry: (count, error) => !isCancelledRequest(error) && !(error instanceof ApiError && error.status < 500) && count < 1,
    refetchOnWindowFocus: true,
  } } })
}
