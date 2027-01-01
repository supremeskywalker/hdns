import { useEffect, useId, useRef, type ReactNode } from 'react'
import { AlertCircle, ArrowUpRight, Inbox, Loader2, Search, X } from 'lucide-react'
import { Link } from 'react-router-dom'
import type { Period } from '../lib/types'

export function Spinner({ label = 'Loading…' }: { label?: string }) {
  return <span className="loading" role="status"><Loader2 className="spin" size={18} />{label}</span>
}
export function Loading() { return <div className="loading-panel"><Spinner /></div> }
export function ErrorState({ error, retry }: { error: Error; retry: () => void }) {
  return <div className="error-state" role="alert"><AlertCircle size={22} /><div><strong>We couldn’t load this data</strong><p>{error.message}</p></div><button className="button secondary" onClick={retry}>Try again</button></div>
}
export function Empty({ title = 'Nothing here yet', description, action }: { title?: string; description: string; action?: ReactNode }) {
  return <div className="empty"><div className="empty-icon"><Inbox size={25} strokeWidth={1.5} /></div><h3>{title}</h3><p>{description}</p>{action}</div>
}
export function ConnectLink() { return <Link to="/integrations" className="button primary">Connect an integration<ArrowUpRight size={16} /></Link> }
export function PageHeader({ eyebrow, title, description, actions }: { eyebrow?: string; title: string; description: string; actions?: ReactNode }) {
  return <div className="page-header"><div>{eyebrow && <div className="eyebrow">{eyebrow}</div>}<h1>{title}</h1><p>{description}</p></div>{actions && <div className="header-actions">{actions}</div>}</div>
}
export function PeriodPicker({ value, onChange }: { value: Period; onChange: (value: Period) => void }) {
  return <div className="segmented" aria-label="Reporting period">{(['24h', '7d', '30d'] as Period[]).map(period => <button key={period} aria-pressed={period === value} className={period === value ? 'active' : ''} onClick={() => onChange(period)}>{period === '24h' ? '24 hours' : period === '7d' ? '7 days' : '30 days'}</button>)}</div>
}
export function SearchField({ value, onChange, placeholder = 'Search…' }: { value: string; onChange: (value: string) => void; placeholder?: string }) {
  return <div className="search-field"><Search size={17} /><input aria-label={placeholder} type="search" value={value} onChange={event => onChange(event.target.value)} placeholder={placeholder} /></div>
}
export function Badge({ children, tone = 'neutral' }: { children: ReactNode; tone?: 'neutral' | 'success' | 'danger' | 'warning' }) {
  return <span className={`badge ${tone}`}><span className="badge-dot" />{children}</span>
}
export function Modal({ title, description, children, onClose, busy = false, wide = false }: { title: string; description?: string; children: ReactNode; onClose: () => void; busy?: boolean; wide?: boolean }) {
  const reference = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const latest = useRef({ busy, onClose })
  latest.current = { busy, onClose }
  useEffect(() => {
    const dialog = reference.current
    const focused = document.activeElement as HTMLElement | null
    dialog?.showModal()
    const cancel = (event: Event) => { event.preventDefault(); if (!latest.current.busy) latest.current.onClose() }
    dialog?.addEventListener('cancel', cancel)
    const originalOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => { dialog?.removeEventListener('cancel', cancel); dialog?.close(); document.body.style.overflow = originalOverflow; focused?.focus() }
  }, [])
  return <dialog ref={reference} className={`modal ${wide ? 'wide' : ''}`} aria-labelledby={titleId}><div className="modal-header"><div><h2 id={titleId}>{title}</h2>{description && <p>{description}</p>}</div><button type="button" className="icon-button" onClick={onClose} disabled={busy} aria-label="Close dialog"><X size={20} /></button></div>{children}</dialog>
}
export function Confirm({ title, children, onConfirm, onClose, pending, error, label = 'Delete', dangerous = true }: { title: string; children: ReactNode; onConfirm: () => void; onClose: () => void; pending: boolean; error?: Error | null; label?: string; dangerous?: boolean }) {
  return <Modal title={title} onClose={onClose} busy={pending}><div className="modal-body prose">{children}{error && <p className="form-error" role="alert">{error.message}</p>}</div><div className="modal-footer"><button className="button secondary" onClick={onClose} disabled={pending}>Cancel</button><button className={`button ${dangerous ? 'danger' : 'primary'}`} onClick={onConfirm} disabled={pending}>{pending && <Loader2 size={16} className="spin" />}{pending ? 'Working…' : label}</button></div></Modal>
}
export function SaveButton({ pending, label = 'Save changes' }: { pending: boolean; label?: string }) {
  return <button type="submit" className="button primary" disabled={pending}>{pending && <Loader2 size={16} className="spin" />}{pending ? 'Saving…' : label}</button>
}
export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>
}
export function ConfigNotice() {
  return <div className="notice"><AlertCircle size={18} /><span>Configuration is stored in HDNS. To change DNS behavior, explicitly apply rules from <Link to="/integrations">Integrations</Link>.</span></div>
}
