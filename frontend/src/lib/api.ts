let sessionRevision = 0

export function advanceSession(): number {
  sessionRevision += 1
  return sessionRevision
}

export function isCancelledRequest(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'name' in error && error.name === 'AbortError'
}

function assertCurrentSession(revision: number, signal?: AbortSignal | null) {
  if (revision !== sessionRevision || signal?.aborted) {
    throw new DOMException('The request belongs to an inactive session.', 'AbortError')
  }
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export async function api<T>(path: string, options: Omit<RequestInit, 'body'> & { body?: unknown } = {}): Promise<T> {
  const { body, ...init } = options
  const revision = sessionRevision
  assertCurrentSession(revision, init.signal)
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  headers.set('Content-Type', 'application/json')
  headers.set('X-HDNS-Request', '1')
  const response = await fetch(`/api/v1${path}`, {
    ...init,
    credentials: 'include',
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  assertCurrentSession(revision, init.signal)
  if (!response.ok) {
    const payload = await response.json().catch(() => null) as { error?: string } | null
    assertCurrentSession(revision, init.signal)
    if (response.status === 401 && !['/auth/me', '/auth/login', '/setup'].includes(path)) {
      window.dispatchEvent(new Event('hdns:unauthorized'))
    }
    throw new ApiError(payload?.error || `Request failed (${response.status})`, response.status)
  }
  if (response.status === 204) return undefined as T
  const text = await response.text()
  assertCurrentSession(revision, init.signal)
  return (text ? JSON.parse(text) : undefined) as T
}

export function queryString(values: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams()
  Object.entries(values).forEach(([key, value]) => {
    if (value !== undefined && value !== '') params.set(key, String(value))
  })
  return params.toString() ? `?${params}` : ''
}

export const resourcePath = (resource: string, id: string) => `/${resource}/${encodeURIComponent(id)}`
