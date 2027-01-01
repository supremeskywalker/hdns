import { afterEach, describe, expect, it, vi } from 'vitest'
import { advanceSession, api, ApiError, isCancelledRequest, queryString, resourcePath } from './api'

afterEach(() => vi.unstubAllGlobals())

describe('API transport', () => {
  it('recognizes browser AbortErrors without depending on the Error realm', () => {
    expect(isCancelledRequest(new DOMException('Inactive session', 'AbortError'))).toBe(true)
    expect(isCancelledRequest({ name: 'AbortError' })).toBe(true)
    expect(isCancelledRequest(new Error('Network failure'))).toBe(false)
    expect(isCancelledRequest(null)).toBe(false)
  })
  it('uses only the same-origin API, JSON, cookies, and request header', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: 'one' }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const controller = new AbortController()
    expect(await api('/devices', { method: 'POST', body: { name: 'Office' }, signal: controller.signal, headers: new Headers({ 'X-Custom': 'yes', 'X-HDNS-Request': 'wrong' }) })).toEqual({ id: 'one' })
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/v1/devices')
    expect(init.credentials).toBe('include')
    expect(init.body).toBe('{"name":"Office"}')
    expect(init.signal).toBe(controller.signal)
    const headers = new Headers(init.headers)
    expect(headers.get('X-HDNS-Request')).toBe('1')
    expect(headers.get('Content-Type')).toBe('application/json')
    expect(headers.get('X-Custom')).toBe('yes')
  })

  it('reads bare arrays without an envelope', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('[{"id":"one"}]')))
    expect(await api('/policies')).toEqual([{ id: 'one' }])
  })

  it('handles no-content deletes', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(null, { status: 204 })))
    expect(await api('/devices/one', { method: 'DELETE' })).toBeUndefined()
  })

  it('surfaces server error messages and status', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{"error":"Invalid hostname"}', { status: 400 })))
    await expect(api('/filtering')).rejects.toMatchObject({ message: 'Invalid hostname', status: 400, name: 'ApiError' })
  })

  it('handles non-JSON gateway errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<html>Bad gateway</html>', { status: 502 })))
    await expect(api('/dashboard')).rejects.toEqual(new ApiError('Request failed (502)', 502))
  })

  it('notifies the app about expired sessions', async () => {
    const dispatchEvent = vi.fn()
    vi.stubGlobal('window', { dispatchEvent })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{"error":"Unauthorized"}', { status: 401 })))
    await expect(api('/devices')).rejects.toMatchObject({ status: 401 })
    expect(dispatchEvent).toHaveBeenCalledWith(expect.objectContaining({ type: 'hdns:unauthorized' }))
  })

  it('does not loop on rejected login credentials', async () => {
    const dispatchEvent = vi.fn()
    vi.stubGlobal('window', { dispatchEvent })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{"error":"Invalid credentials"}', { status: 401 })))
    await expect(api('/auth/login', { method: 'POST' })).rejects.toMatchObject({ status: 401 })
    expect(dispatchEvent).not.toHaveBeenCalled()
  })

  it.each([200, 401])('discards a late %s response after the session changes', async status => {
    let complete!: (response: Response) => void
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(resolve => { complete = resolve })))
    const dispatchEvent = vi.fn()
    vi.stubGlobal('window', { dispatchEvent })
    const request = api('/devices')
    const assertion = expect(request).rejects.toMatchObject({ name: 'AbortError' })
    advanceSession()
    complete(new Response(JSON.stringify(status === 200 ? [{ name: 'Private old data' }] : { error: 'Expired old session' }), { status }))
    await assertion
    expect(dispatchEvent).not.toHaveBeenCalled()
  })

  it('discards a response if its body finishes after a session transition', async () => {
    let complete!: (text: string) => void
    const text = vi.fn(() => new Promise<string>(resolve => { complete = resolve }))
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, text }))
    const request = api('/queries/private-id')
    const assertion = expect(request).rejects.toMatchObject({ name: 'AbortError' })
    await vi.waitFor(() => expect(text).toHaveBeenCalled())
    advanceSession()
    complete('{"response":"Old private data"}')
    await assertion
  })

  it('ignores a cancelled request even if its transport returns a 401', async () => {
    let complete!: (response: Response) => void
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(resolve => { complete = resolve })))
    const dispatchEvent = vi.fn()
    vi.stubGlobal('window', { dispatchEvent })
    const controller = new AbortController()
    const request = api('/devices', { signal: controller.signal })
    const assertion = expect(request).rejects.toMatchObject({ name: 'AbortError' })
    controller.abort()
    complete(new Response('{"error":"Expired"}', { status: 401 }))
    await assertion
    expect(dispatchEvent).not.toHaveBeenCalled()
  })
})

describe('URL helpers', () => {
  it('encodes filters and preserves zero while omitting empty values', () => {
    expect(queryString({ search: 'a&b.example', page: 0, type: '', client: undefined })).toBe('?search=a%26b.example&page=0')
    expect(queryString({})).toBe('')
  })
  it('escapes resource IDs', () => expect(resourcePath('queries', 'a/b?x')).toBe('/queries/a%2Fb%3Fx'))
})
