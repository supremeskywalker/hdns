import { useQuery } from '@tanstack/react-query'
import { ArrowUpRight } from 'lucide-react'
import { api, resourcePath } from '../lib/api'
import { dateTime, number, timezone } from '../lib/format'
import type { Query } from '../lib/types'
import { Badge, ErrorState, Loading, Modal } from './ui'

export function QueryTable({ items, onSelect }: { items: Query[]; onSelect: (id: string) => void }) {
  return <div className="table-scroll"><table><thead><tr><th>Domain</th><th>Client</th><th>Type</th><th>Status</th><th>Response</th><th>Time</th><th><span className="sr-only">Details</span></th></tr></thead><tbody>{items.map(query => <tr key={query.id}><td><button className="domain-link mono" onClick={() => onSelect(query.id)}>{query.domain}</button></td><td className="mono muted">{query.client}</td><td><span className="type-tag">{query.record_type}</span></td><td><Badge tone={query.blocked ? 'danger' : 'success'}>{query.blocked ? 'Blocked' : 'Allowed'}</Badge></td><td className="tabular muted">{number(query.elapsed_ms)} ms</td><td className="muted nowrap">{dateTime(query.occurred_at)}</td><td><button className="icon-button" aria-label={`Inspect ${query.domain}`} onClick={() => onSelect(query.id)}><ArrowUpRight size={16} /></button></td></tr>)}</tbody></table></div>
}

export function QueryDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const query = useQuery({ queryKey: ['query', id], queryFn: ({ signal }) => api<Query>(resourcePath('queries', id), { signal }) })
  return <Modal title="Query details" description="The DNS request and its engine response." onClose={onClose} wide>{query.isPending ? <Loading /> : query.error ? <div className="modal-body"><ErrorState error={query.error} retry={() => void query.refetch()} /></div> : <div className="modal-body"><div className="detail-domain mono">{query.data.domain}</div><dl className="detail-grid"><div><dt>Status</dt><dd><Badge tone={query.data.blocked ? 'danger' : 'success'}>{query.data.blocked ? 'Blocked' : 'Allowed'}</Badge></dd></div><div><dt>Record type</dt><dd>{query.data.record_type}</dd></div><div><dt>Client</dt><dd className="mono">{query.data.client}</dd></div><div><dt>Elapsed time</dt><dd>{number(query.data.elapsed_ms)} ms</dd></div><div><dt>Occurred at · {timezone}</dt><dd>{dateTime(query.data.occurred_at)}</dd></div><div><dt>Integration ID</dt><dd className="mono break-all">{query.data.integration_id}</dd></div></dl><h3 className="section-label">Engine response</h3><pre className="response-json">{query.data.response == null ? 'No response details were provided by the engine.' : typeof query.data.response === 'string' ? query.data.response : JSON.stringify(query.data.response, null, 2)}</pre><p className="text-xs muted break-all">Query ID: {query.data.id}</p></div>}<div className="modal-footer"><button className="button secondary" onClick={onClose}>Close</button></div></Modal>
}
