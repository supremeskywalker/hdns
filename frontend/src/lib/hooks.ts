import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api, isCancelledRequest } from './api'
import { useToast } from '../components/Toast'

export function useDebounced<T>(value: T, delay = 300): T {
  const [result, setResult] = useState(value)
  useEffect(() => {
    const timeout = setTimeout(() => setResult(value), delay)
    return () => clearTimeout(timeout)
  }, [value, delay])
  return result
}

export function useAction<T>(onSuccess?: () => void) {
  const client = useQueryClient()
  const toast = useToast()
  return useMutation({
    mutationFn: ({ path, method, body }: { path: string; method: string; body?: T; success: string }) => api(path, { method, body }),
    onSuccess: (_, variables) => {
      toast(variables.success, 'success')
      onSuccess?.()
    },
    onError: (error: Error) => { if (!isCancelledRequest(error)) toast(error.message, 'error') },
    onSettled: () => client.invalidateQueries({ predicate: query => !['setup', 'me'].includes(String(query.queryKey[0])) }),
  })
}
