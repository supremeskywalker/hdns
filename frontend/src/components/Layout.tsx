import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { useMutation } from '@tanstack/react-query'
import { Activity, BarChart3, ChevronRight, Globe2, LayoutDashboard, ListFilter, LogOut, Menu, Monitor, Moon, Plug, Settings, ShieldCheck, SlidersHorizontal, Sun, X } from 'lucide-react'
import { api, isCancelledRequest } from '../lib/api'
import type { User } from '../lib/types'
import { timezone } from '../lib/format'
import { preferredTheme } from '../lib/theme'
import { useToast } from './Toast'
import { useAuthSession } from './Auth'

const navigation = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/analytics', label: 'Analytics', icon: BarChart3 },
  { to: '/queries', label: 'Query log', icon: Activity },
  { to: '/devices', label: 'Devices', icon: Monitor },
  { to: '/filtering', label: 'Filtering', icon: ListFilter },
  { to: '/policies', label: 'Policies', icon: SlidersHorizontal },
  { to: '/integrations', label: 'Integrations', icon: Plug },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export function Layout({ user, children }: { user: User; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const [theme, setTheme] = useState(preferredTheme)
  const { setSession } = useAuthSession()
  const toast = useToast()
  const location = useLocation()
  const current = navigation.find(item => item.to === location.pathname)?.label || 'Workspace'
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem('hdns-theme', theme) } catch { return }
  }, [theme])
  useEffect(() => { document.title = `${current} · HDNS` }, [current])
  const logout = useMutation({ mutationFn: () => api('/auth/logout', { method: 'POST' }), onSuccess: () => { setSession(null); toast('You have been signed out.') }, onError: (error: Error) => { if (!isCancelledRequest(error)) toast(error.message, 'error') } })
  return <div className="app-layout"><a className="skip-link" href="#main">Skip to content</a>{open && <button className="nav-backdrop" aria-label="Close navigation" onClick={() => setOpen(false)} />}<aside className={`sidebar ${open ? 'open' : ''}`}><div className="sidebar-brand"><NavLink to="/" className="brand" onClick={() => setOpen(false)}><span className="brand-mark"><ShieldCheck size={23} /></span><span>hdns<span className="brand-period">.</span></span></NavLink><button className="icon-button mobile-only" aria-label="Close navigation" onClick={() => setOpen(false)}><X size={20} /></button></div><div className="workspace-label"><span className="workspace-icon"><Globe2 size={17} /></span><div><strong>DNS workspace</strong><span>Administration</span></div></div><div className="nav-caption">WORKSPACE</div><nav aria-label="Main navigation">{navigation.map(({ to, label, icon: Icon }, index) => <NavLink key={to} to={to} end={to === '/'} onClick={() => setOpen(false)} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''} ${index === 6 ? 'nav-separator' : ''}`}><Icon size={18} strokeWidth={1.8} /><span>{label}</span></NavLink>)}</nav><div className="sidebar-bottom"><div className="privacy-note"><ShieldCheck size={18} /><span>Your network.<br /><strong>Your control.</strong></span></div><div className="user-menu"><span className="avatar">{user.username.slice(0, 2).toUpperCase()}</span><div><strong>{user.username}</strong><span>Administrator</span></div><button className="icon-button" aria-label="Sign out" title="Sign out" disabled={logout.isPending} onClick={() => logout.mutate()}><LogOut size={17} /></button></div></div></aside><div className="main-shell"><header className="topbar"><div className="breadcrumbs"><button className="icon-button mobile-only" aria-label="Open navigation" aria-expanded={open} onClick={() => setOpen(true)}><Menu size={21} /></button><span className="muted">Workspace</span><ChevronRight size={14} /><span>{current}</span></div><div className="topbar-actions"><span className="timezone"><Globe2 size={14} />{timezone}</span><span className="topbar-divider" /><button className="icon-button theme-toggle" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`} title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</button></div></header><main id="main" className="main-content" tabIndex={-1}>{children}<footer className="page-footer"><span>HDNS <span className="footer-dot">·</span> DNS control plane</span><span>All times in {timezone}</span></footer></main></div></div>
}
