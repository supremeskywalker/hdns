import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { ChevronLeft, ChevronRight, RefreshCw } from 'lucide-react'
import { api, queryString } from '../lib/api'
import { useDebounced } from '../lib/hooks'
import { number } from '../lib/format'
import type { Period, Query } from '../lib/types'
import { Empty, ErrorState, Loading, PageHeader, PeriodPicker, SearchField } from '../components/ui'
import { QueryDetail, QueryTable } from '../components/QueryTable'

export function Queries() {
  const [params, setParams] = useSearchParams()
  const [selected, setSelected] = useState<string | null>(null)
  const search = params.get('search') || ''
  const debounced = useDebounced(search)
  const status = ['all', 'blocked', 'allowed'].includes(params.get('status') || '') ? params.get('status')! : 'all'
  const type = params.get('type') || ''
  const client = params.get('client') || ''
  const debouncedClient = useDebounced(client)
  const period: Period = ['24h', '7d', '30d'].includes(params.get('period') || '') ? params.get('period') as Period : '24h'
  const page = Math.max(1, Number(params.get('page')) || 1)
  const update = (key: string, value: string) => setParams(previous => { const next = new URLSearchParams(previous); if (value) next.set(key, value); else next.delete(key); if (key !== 'page') next.delete('page'); return next }, { replace: true })
  const result = useQuery({ queryKey: ['queries', debounced, status, type, debouncedClient, period, page], queryFn: ({ signal }) => api<{ items: Query[]; total: number; page: number; page_size: number }>(`/queries${queryString({ search: debounced, status, type, client: debouncedClient, period, page, page_size: 50 })}`, { signal }), placeholderData: keepPreviousData })
  const totalPages = Math.max(1, Math.ceil((result.data?.total || 0) / (result.data?.page_size || 50)))
  return <><PageHeader eyebrow="REQUEST EXPLORER" title="Query log" description="Inspect DNS requests, responses, and filtering decisions." actions={<><button className="button secondary" onClick={() => void result.refetch()} disabled={result.isFetching}><RefreshCw size={15} className={result.isFetching ? 'spin' : ''} />Refresh</button><PeriodPicker value={period} onChange={value => update('period', value)} /></>} /><section className="panel"><div className="filter-toolbar"><SearchField value={search} onChange={value => update('search', value)} placeholder="Search domains or clients…" /><div className="filter-controls"><select aria-label="Query status" value={status} onChange={event => update('status', event.target.value)}><option value="all">All statuses</option><option value="blocked">Blocked</option><option value="allowed">Allowed</option></select><select aria-label="Record type" value={type} onChange={event => update('type', event.target.value)}><option value="">All record types</option>{['A', 'AAAA', 'HTTPS', 'SVCB', 'CNAME', 'MX', 'TXT', 'PTR', 'SOA', 'NS', 'SRV', 'CAA', 'DNSKEY', 'DS', 'NAPTR', 'ANY'].map(record => <option key={record}>{record}</option>)}</select><input className="client-filter mono" aria-label="Filter by client" placeholder="Client IP or name" value={client} onChange={event => update('client', event.target.value)} /></div></div>{result.error ? <ErrorState error={result.error} retry={() => void result.refetch()} /> : result.isPending ? <Loading /> : result.data.items.length ? <QueryTable items={result.data.items} onSelect={setSelected} /> : <Empty title={search || client || status !== 'all' || type ? 'No matching queries' : 'No queries in this period'} description="Try another time range or filter. If your engine is new, sync it from Integrations." action={<button className="button secondary" onClick={() => setParams({ period })}>Clear filters</button>} />}<div className="pagination"><span>{result.data ? `${number(result.data.total)} requests` : '—'}{result.isFetching && !result.isPending ? ' · Updating…' : ''}</span><div><span>Page {page} of {totalPages}</span><button className="icon-button" aria-label="Previous page" disabled={page <= 1 || result.isFetching} onClick={() => update('page', String(page - 1))}><ChevronLeft size={18} /></button><button className="icon-button" aria-label="Next page" disabled={page >= totalPages || result.isFetching || result.isError} onClick={() => update('page', String(page + 1))}><ChevronRight size={18} /></button></div></div></section>{selected && <QueryDetail id={selected} onClose={() => setSelected(null)} />}</>
}
