import { useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Clock3, Database, KeyRound, RefreshCw, ShieldCheck } from 'lucide-react'
import { api } from '../lib/api'
import { useAction } from '../lib/hooks'
import { dateTime, timezone } from '../lib/format'
import type { Audit, Settings as SettingsData } from '../lib/types'
import { Empty, ErrorState, Field, Loading, PageHeader, SaveButton } from '../components/ui'

export function Settings() {
  const result = useQuery({ queryKey: ['settings'], queryFn: ({ signal }) => api<SettingsData>('/settings', { signal }) })
  const audit = useQuery({ queryKey: ['audit'], queryFn: ({ signal }) => api<Audit[]>('/audit?limit=100', { signal }) })
  return <><PageHeader eyebrow="WORKSPACE PREFERENCES" title="Settings" description="Control data retention, synchronization, and account security." />{result.error ? <ErrorState error={result.error} retry={() => void result.refetch()} /> : result.isPending ? <Loading /> : <SettingsForm settings={result.data} key={`${result.data.retention_days}-${result.data.sync_interval_seconds}`} />}<PasswordForm /><section className="panel"><div className="panel-header"><div><h2>Audit trail</h2><p>The latest 100 administrative events <span className="footer-dot">·</span> {timezone}</p></div><button className="button secondary" disabled={audit.isFetching} onClick={() => void audit.refetch()}><RefreshCw size={14} className={audit.isFetching ? 'spin' : ''} />Refresh</button></div>{audit.error ? <ErrorState error={audit.error} retry={() => void audit.refetch()} /> : audit.isPending ? <Loading /> : audit.data.length ? <div className="table-scroll audit-table"><table><thead><tr><th>Action</th><th>Entity</th><th>Actor</th><th>Time</th></tr></thead><tbody>{audit.data.map(entry => <tr key={entry.id}><td><span className="audit-action"><ShieldCheck size={15} />{entry.action}</span></td><td className="mono">{entry.entity || '—'}</td><td className="mono muted">{entry.actor_id || 'System'}</td><td className="nowrap muted">{dateTime(entry.created_at)}</td></tr>)}</tbody></table></div> : <Empty title="No administrative events yet" description="Changes to your workspace will be recorded here." />}</section><div className="settings-meta"><span>HDNS {result.data?.version ? `v${result.data.version.replace(/^v/, '')}` : ''}</span><span>Session-based authentication <span className="footer-dot">·</span> Same-origin API</span></div></>
}

function SettingsForm({ settings }: { settings: SettingsData }) {
  const [retention, setRetention] = useState(settings.retention_days)
  const [interval, setInterval] = useState(settings.sync_interval_seconds)
  const mutation = useAction<{ retention_days: number; sync_interval_seconds: number }>()
  const submit = (event: FormEvent) => { event.preventDefault(); mutation.mutate({ path: '/settings', method: 'PUT', body: { retention_days: retention, sync_interval_seconds: interval }, success: 'Workspace settings saved.' }) }
  return <section className="panel settings-panel"><div className="panel-header"><div><h2>Data & synchronization</h2><p>Keep the history you need. Sync on your schedule.</p></div><Database size={21} className="muted" /></div><form onSubmit={submit}><fieldset className="settings-fields" disabled={mutation.isPending}><div className="setting-row"><div><h3><Database size={16} />Query retention</h3><p>How long DNS query records are retained by HDNS. Reducing this may permanently remove older data.</p></div><Field label="Retention, in days"><input type="number" min={1} max={3650} required value={retention} onChange={event => setRetention(event.target.valueAsNumber)} /></Field></div><div className="setting-row"><div><h3><Clock3 size={16} />Sync interval</h3><p>How often HDNS imports query activity from enabled integrations. Syncing does not apply filtering rules.</p></div><Field label="Interval, in seconds"><input type="number" min={30} max={86400} required value={interval} onChange={event => setInterval(event.target.valueAsNumber)} /></Field></div></fieldset><div className="settings-save"><SaveButton pending={mutation.isPending} /></div></form></section>
}

function PasswordForm() {
  const [current, setCurrent] = useState('')
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [error, setError] = useState('')
  const mutation = useAction<{ current_password: string; new_password: string }>(() => { setCurrent(''); setPassword(''); setConfirmation(''); setError('') })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (password !== confirmation) { setError('New passwords do not match.'); return }
    setError('')
    mutation.mutate({ path: '/auth/password', method: 'POST', body: { current_password: current, new_password: password }, success: 'Password changed. All other sessions have been revoked.' })
  }
  return <section className="panel settings-panel"><div className="panel-header"><div><h2>Account security</h2><p>Changing your password rotates this session and revokes all previous sessions.</p></div><KeyRound size={21} className="muted" /></div><form onSubmit={submit}><fieldset className="password-fields" disabled={mutation.isPending}><Field label="Current password"><input type="password" autoComplete="current-password" required value={current} onChange={event => setCurrent(event.target.value)} /></Field><Field label="New password" hint="At least 12 characters."><input type="password" autoComplete="new-password" required minLength={12} value={password} onChange={event => setPassword(event.target.value)} /></Field><Field label="Confirm new password"><input type="password" autoComplete="new-password" required minLength={12} value={confirmation} onChange={event => setConfirmation(event.target.value)} /></Field>{error && <p className="form-error" role="alert">{error}</p>}</fieldset><div className="settings-save"><SaveButton pending={mutation.isPending} label="Change password" /></div></form></section>
}
