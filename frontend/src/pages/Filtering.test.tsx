import { StrictMode } from 'react'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Filtering } from './Filtering'
import { ToastProvider } from '../components/Toast'
import type { FilterRule } from '../lib/types'

let rules: FilterRule[]
let client: QueryClient
let updateFailure: boolean
let pendingUpdate: Promise<Response> | undefined
const requests: { path: string; method: string; body: Record<string, unknown> | undefined; init?: RequestInit }[] = []
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })

function renderFiltering() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<StrictMode><QueryClientProvider client={client}><MemoryRouter><ToastProvider><Filtering /></ToastProvider></MemoryRouter></QueryClientProvider></StrictMode>)
}

beforeEach(() => {
  rules = []
  requests.length = 0
  updateFailure = false
  pendingUpdate = undefined
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(input, 'http://localhost')
    const method = init?.method || 'GET'
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : undefined
    requests.push({ path: url.pathname + url.search, method, body, init })
    if (url.pathname === '/api/v1/filtering' && method === 'GET') {
      const kind = url.searchParams.get('kind')
      const search = url.searchParams.get('search') || ''
      return json(rules.filter(rule => (!kind || kind === 'all' || rule.kind === kind) && rule.domain.includes(search)))
    }
    if (url.pathname === '/api/v1/filtering' && method === 'POST') {
      const rule = { id: 'rule-1', domain: String(body?.domain), kind: body?.kind as FilterRule['kind'], created_at: '2027-01-01T12:00:00Z' }
      rules.push(rule)
      return json(rule, 201)
    }
    if (url.pathname === '/api/v1/filtering/rule-1' && method === 'PUT') {
      if (updateFailure) return json({ error: 'Hostname already configured' }, 409)
      const updated = { ...rules[0], domain: String(body?.domain), kind: body?.kind as FilterRule['kind'] }
      rules = [updated]
      return pendingUpdate || json(updated)
    }
    if (url.pathname === '/api/v1/filtering/rule-1' && method === 'DELETE') {
      rules = []
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request: ${method} ${url.pathname}`)
  }))
})

afterEach(() => client?.clear())

describe('filtering rule lifecycle', () => {
  it('creates, edits, and deletes stored rules without ever applying engine changes', async () => {
    renderFiltering()
    await screen.findByRole('heading', { name: 'Make the rules your own' })
    expect(requests.some(request => request.path.endsWith('kind=all'))).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
    let dialog = within(screen.getByRole('dialog'))
    fireEvent.change(dialog.getByLabelText(/^Hostname/), { target: { value: ' tracker.example ' } })
    fireEvent.click(dialog.getByRole('button', { name: 'Save rule' }))
    await screen.findByText('tracker.example')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(requests.find(request => request.method === 'POST')?.body).toEqual({ domain: 'tracker.example', kind: 'block' })

    fireEvent.click(screen.getByRole('button', { name: 'Edit tracker.example' }))
    dialog = within(screen.getByRole('dialog'))
    expect((dialog.getByLabelText(/^Hostname/) as HTMLInputElement).value).toBe('tracker.example')
    expect((dialog.getByLabelText('Action') as HTMLSelectElement).value).toBe('block')
    expect(dialog.getByText('Saving does not modify your DNS engine. Explicitly apply rules from Integrations.')).toBeTruthy()
    fireEvent.change(dialog.getByLabelText(/^Hostname/), { target: { value: 'safe.example' } })
    fireEvent.change(dialog.getByLabelText('Action'), { target: { value: 'allow' } })
    let finishUpdate!: (response: Response) => void
    pendingUpdate = new Promise(resolve => { finishUpdate = resolve })
    fireEvent.click(dialog.getByRole('button', { name: 'Save rule' }))
    await waitFor(() => expect(dialog.getByRole('button', { name: 'Saving…' }).hasAttribute('disabled')).toBe(true))
    expect(dialog.getByRole('button', { name: 'Cancel' }).hasAttribute('disabled')).toBe(true)
    expect(dialog.getByRole('button', { name: 'Close dialog' }).hasAttribute('disabled')).toBe(true)
    const update = requests.find(request => request.method === 'PUT')!
    expect(update.path).toBe('/api/v1/filtering/rule-1')
    expect(update.body).toEqual({ domain: 'safe.example', kind: 'allow' })
    expect(update.init?.credentials).toBe('include')
    expect(new Headers(update.init?.headers).get('X-HDNS-Request')).toBe('1')
    await act(async () => finishUpdate(json(rules[0])))
    await screen.findByText('safe.example')
    expect(screen.queryByText('tracker.example')).toBeNull()
    const row = screen.getByText('safe.example').closest('tr')!
    expect(within(row).getByText('Allow')).toBeTruthy()
    expect(within(row).getByText('Stored configuration')).toBeTruthy()
    expect(screen.queryByRole('dialog')).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Delete safe.example' }))
    dialog = within(screen.getByRole('dialog'))
    expect(requests.filter(request => request.method === 'DELETE')).toHaveLength(0)
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }))
    expect(screen.getByText('safe.example')).toBeTruthy()
    expect(requests.filter(request => request.method === 'DELETE')).toHaveLength(0)
    fireEvent.click(screen.getByRole('button', { name: 'Delete safe.example' }))
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }))
    await screen.findByRole('heading', { name: 'Make the rules your own' })
    expect(requests.filter(request => request.method === 'DELETE')).toHaveLength(1)
    expect(requests.some(request => request.path.includes('/integrations') || request.path.includes('/apply'))).toBe(false)
    expect(requests.filter(request => request.body).every(request => ['allow', 'block'].includes(String(request.body?.kind)))).toBe(true)
  })

  it('cancels editing without sending PUT or changing the saved rule', async () => {
    rules = [{ id: 'rule-1', domain: 'original.example', kind: 'allow', created_at: '2027-01-01T12:00:00Z' }]
    renderFiltering()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit original.example' }))
    const dialog = within(screen.getByRole('dialog'))
    fireEvent.change(dialog.getByLabelText(/^Hostname/), { target: { value: 'unsaved.example' } })
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }))
    expect(screen.getByText('original.example')).toBeTruthy()
    expect(requests.some(request => request.method === 'PUT')).toBe(false)
  })

  it('keeps editing open on a server validation error and supports retry', async () => {
    rules = [{ id: 'rule-1', domain: 'original.example', kind: 'block', created_at: '2027-01-01T12:00:00Z' }]
    renderFiltering()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit original.example' }))
    const dialog = within(screen.getByRole('dialog'))
    fireEvent.change(dialog.getByLabelText(/^Hostname/), { target: { value: 'edited.example' } })
    updateFailure = true
    fireEvent.click(dialog.getByRole('button', { name: 'Save rule' }))
    await dialog.findByRole('alert')
    expect(dialog.getByRole('alert').textContent).toBe('Hostname already configured')
    expect((dialog.getByLabelText(/^Hostname/) as HTMLInputElement).value).toBe('edited.example')
    expect(screen.getByText('original.example')).toBeTruthy()
    expect(dialog.getByRole('button', { name: 'Save rule' }).hasAttribute('disabled')).toBe(false)
    updateFailure = false
    fireEvent.click(dialog.getByRole('button', { name: 'Save rule' }))
    await screen.findByText('edited.example')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(requests.filter(request => request.method === 'PUT')).toHaveLength(2)
    expect(requests.some(request => request.path.includes('/apply'))).toBe(false)
  })
})
