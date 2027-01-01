import { StrictMode } from 'react'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthGate } from './Auth'
import { Layout } from './Layout'
import { ToastProvider } from './Toast'
import { api } from '../lib/api'
import { useAction } from '../lib/hooks'
import type { User } from '../lib/types'

const alice: User = { id: 'alice-id', username: 'alice' }
const bob: User = { id: 'bob-id', username: 'bob' }
const clients = new Set<QueryClient>()
let currentUser: User | null
let setupRequired: boolean
let loginFailure: boolean
let logoutResponse: (() => Promise<Response>) | undefined
let protectedResponse: (() => Promise<Response>) | undefined
let updateResponse: (() => Promise<Response>) | undefined

const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })

function deferredResponse() {
  let resolve!: (response: Response) => void
  const promise = new Promise<Response>(complete => { resolve = complete })
  return { promise, resolve }
}

const fetchMock = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>()

function PrivateRoute() {
  const location = useLocation()
  const client = useQueryClient()
  clients.add(client)
  const result = useQuery({ queryKey: ['private', location.pathname], queryFn: ({ signal }) => api<{ name: string }[]>('/devices', { signal }) })
  const update = useAction<{ name: string }>()
  return <section><h1>Protected {location.pathname}</h1>{result.data?.map(device => <p key={device.name}>{device.name}</p>)}<button onClick={() => void result.refetch()}>Refresh private data</button><button onClick={() => update.mutate({ path: '/devices/private-id', method: 'PUT', body: { name: 'old session edit' }, success: 'Old session edit completed' })}>Update private data</button></section>
}

function renderSession(path = '/devices') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  clients.add(client)
  render(<StrictMode><QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><ToastProvider><AuthGate>{user => <Layout user={user}><PrivateRoute /></Layout>}</AuthGate></ToastProvider></MemoryRouter></QueryClientProvider></StrictMode>)
  return client
}

async function signIn(username = 'alice') {
  await screen.findByRole('heading', { name: 'Welcome back.' })
  fireEvent.change(screen.getByLabelText('Username'), { target: { value: username } })
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-password-123' } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

beforeEach(() => {
  currentUser = null
  setupRequired = false
  loginFailure = false
  logoutResponse = undefined
  protectedResponse = undefined
  updateResponse = undefined
  fetchMock.mockReset()
  fetchMock.mockImplementation(async (url, init) => {
    const path = url.replace('/api/v1', '')
    if (path === '/setup' && init?.method !== 'POST') return json({ required: setupRequired })
    if (path === '/auth/me') return currentUser ? json(currentUser) : json({ error: 'Unauthorized' }, 401)
    if ((path === '/auth/login' || path === '/setup') && init?.method === 'POST') {
      if (loginFailure) return json({ error: 'Invalid credentials' }, 401)
      const body = JSON.parse(String(init.body)) as { username: string }
      currentUser = body.username === 'bob' ? bob : alice
      setupRequired = false
      return json(currentUser)
    }
    if (path === '/auth/logout') {
      if (logoutResponse) return logoutResponse()
      currentUser = null
      return new Response(null, { status: 204 })
    }
    if (path === '/devices' && protectedResponse) return protectedResponse()
    if (path === '/devices') return currentUser ? json([{ name: `Private data for ${currentUser.username}` }]) : json({ error: 'Session expired' }, 401)
    if (path === '/devices/private-id' && updateResponse) return updateResponse()
    throw new Error(`Unexpected request: ${init?.method || 'GET'} ${path}`)
  })
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  clients.forEach(client => client.clear())
  clients.clear()
})

describe('session transitions', () => {
  it('restores an existing cookie session without showing login', async () => {
    currentUser = alice
    renderSession('/queries')
    await screen.findByText('Private data for alice')
    expect(screen.getByRole('heading', { name: 'Protected /queries' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Sign in' })).toBeNull()
  })

  it.each(['/', '/analytics', '/queries', '/devices', '/filtering', '/policies', '/integrations', '/settings'])('guards %s and resumes it immediately after login, without reloading', async path => {
    const rootClient = renderSession(path)
    await screen.findByRole('heading', { name: 'Welcome back.' })
    expect(fetchMock.mock.calls.some(([url]) => url.includes('/devices'))).toBe(false)
    const meQuery = rootClient.getQueryCache().find({ queryKey: ['me'] })
    await signIn()
    await screen.findByText('Private data for alice')
    expect(screen.getByRole('heading', { name: `Protected ${path}` })).toBeTruthy()
    expect(rootClient.getQueryCache().find({ queryKey: ['me'] })).toBe(meQuery)
    expect(rootClient.getQueryData(['me'])).toEqual(alice)
  })

  it('finishes setup, authenticates, and opens integration guidance without reloading', async () => {
    setupRequired = true
    const client = renderSession('/settings')
    await screen.findByRole('button', { name: 'Create administrator account' })
    expect(fetchMock.mock.calls.some(([url]) => url.endsWith('/auth/me') || url.endsWith('/devices'))).toBe(false)
    fireEvent.change(screen.getByLabelText(/^Username/), { target: { value: 'alice' } })
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: 'test-password-123' } })
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'test-password-123' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create administrator account' }))
    await screen.findByRole('heading', { name: 'Protected /integrations' })
    await screen.findByText('Private data for alice')
    expect(client.getQueryData(['setup'])).toEqual({ required: false })
    expect(client.getQueryData(['me'])).toEqual(alice)
  })

  it('keeps failed login on the form and allows a successful retry', async () => {
    renderSession()
    loginFailure = true
    await signIn()
    await screen.findAllByText('Invalid credentials')
    expect(screen.queryByText('Private data for alice')).toBeNull()
    expect(screen.getByRole('button', { name: 'Sign in' }).hasAttribute('disabled')).toBe(false)
    loginFailure = false
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await screen.findByText('Private data for alice')
  })

  it('logs out immediately and gives another user a new, empty workspace cache', async () => {
    currentUser = alice
    const rootClient = renderSession()
    await screen.findByText('Private data for alice')
    const aliceClient = [...clients].find(client => client !== rootClient)!
    aliceClient.setQueryData(['query', 'alice-secret'], { response: 'private DNS response' })
    aliceClient.setQueryData(['integrations'], [{ name: 'Alice engine' }])
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await screen.findByRole('heading', { name: 'Welcome back.' })
    expect(screen.queryByRole('heading', { name: 'Protected /devices' })).toBeNull()
    expect(aliceClient.getQueryCache().getAll()).toHaveLength(0)
    expect(aliceClient.getMutationCache().getAll()).toHaveLength(0)
    expect(rootClient.getQueryData(['me'])).toBeNull()
    await signIn('bob')
    await screen.findByText('Private data for bob')
    expect(screen.queryByText('Private data for alice')).toBeNull()
    const bobClient = [...clients].find(client => client !== rootClient && client !== aliceClient)!
    expect(bobClient.getQueryData(['query', 'alice-secret'])).toBeUndefined()
    expect(bobClient.getQueryData(['integrations'])).toBeUndefined()
  })

  it('does not discard the current session when logout fails', async () => {
    currentUser = alice
    const pending = deferredResponse()
    logoutResponse = () => pending.promise
    renderSession()
    await screen.findByText('Private data for alice')
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Sign out' }).hasAttribute('disabled')).toBe(true))
    await act(async () => pending.resolve(json({ error: 'Logout unavailable' }, 503)))
    await screen.findByText('Logout unavailable')
    expect(screen.getByText('Private data for alice')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Sign out' }).hasAttribute('disabled')).toBe(false)
  })

  it('expires a protected session on 401 and allows login on the same route', async () => {
    currentUser = alice
    renderSession('/policies')
    await screen.findByText('Private data for alice')
    currentUser = null
    fireEvent.click(screen.getByRole('button', { name: 'Refresh private data' }))
    await screen.findByRole('heading', { name: 'Welcome back.' })
    expect(screen.queryByText('Private data for alice')).toBeNull()
    await signIn('bob')
    await screen.findByText('Private data for bob')
    expect(screen.getByRole('heading', { name: 'Protected /policies' })).toBeTruthy()
  })

  it.each([200, 401])('ignores a late %s response from a previous session after another user signs in', async status => {
    currentUser = alice
    const rootClient = renderSession()
    await screen.findByText('Private data for alice')
    const oldClient = [...clients].find(client => client !== rootClient)!
    const pending = deferredResponse()
    protectedResponse = () => pending.promise
    fireEvent.click(screen.getByRole('button', { name: 'Refresh private data' }))
    await waitFor(() => expect(fetchMock.mock.calls.filter(([url]) => url.endsWith('/devices')).length).toBeGreaterThanOrEqual(2))
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await screen.findByRole('heading', { name: 'Welcome back.' })
    protectedResponse = undefined
    await signIn('bob')
    await screen.findByText('Private data for bob')
    await act(async () => pending.resolve(status === 200 ? json([{ name: 'Late private Alice data' }]) : json({ error: 'Alice session expired' }, 401)))
    expect(screen.getByText('Private data for bob')).toBeTruthy()
    expect(screen.queryByText('Late private Alice data')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Sign in' })).toBeNull()
    expect(oldClient.getQueryCache().getAll()).toHaveLength(0)
    expect(rootClient.getQueryData(['me'])).toEqual(bob)
  })

  it('ignores a late mutation and its success callback after logout and login', async () => {
    currentUser = alice
    renderSession()
    await screen.findByText('Private data for alice')
    const pending = deferredResponse()
    updateResponse = () => pending.promise
    fireEvent.click(screen.getByRole('button', { name: 'Update private data' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => url.endsWith('/devices/private-id'))).toBe(true))
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await screen.findByRole('heading', { name: 'Welcome back.' })
    await signIn('bob')
    await screen.findByText('Private data for bob')
    await act(async () => pending.resolve(json({ name: 'Old session edit' })))
    expect(screen.queryByText('Old session edit completed')).toBeNull()
    expect(screen.queryByText('The request belongs to an inactive session.')).toBeNull()
    expect(screen.getByText('Private data for bob')).toBeTruthy()
  })
})
