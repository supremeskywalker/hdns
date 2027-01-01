import { createContext, useCallback, useContext, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { QueryClientProvider, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, LockKeyhole, ShieldCheck } from 'lucide-react'
import { advanceSession, api, ApiError, isCancelledRequest } from '../lib/api'
import { createQueryClient } from '../lib/queryClient'
import type { User } from '../lib/types'
import { ErrorState, Field, Loading, SaveButton } from './ui'
import { useToast } from './Toast'

type AuthSession = { setSession: (user: User | null) => void }
const AuthSessionContext = createContext<AuthSession | null>(null)

export function useAuthSession() {
  const session = useContext(AuthSessionContext)
  if (!session) throw new Error('Authentication must be used within AuthGate.')
  return session
}

export function AuthGate({ children }: { children: (user: User) => ReactNode }) {
  const client = useQueryClient()
  const [workspace, setWorkspace] = useState(() => ({ client: createQueryClient(), revision: 0 }))
  const setup = useQuery({ queryKey: ['setup'], queryFn: ({ signal }) => api<{ required: boolean }>('/setup', { signal }), staleTime: Infinity })
  const me = useQuery({ queryKey: ['me'], enabled: setup.data?.required === false, retry: false, staleTime: Infinity, queryFn: async ({ signal }) => {
    try { return await api<User>('/auth/me', { signal }) } catch (error) { if (error instanceof ApiError && error.status === 401) return null; throw error }
  } })
  const setSession = useCallback((user: User | null) => {
    const revision = advanceSession()
    void client.cancelQueries()
    void workspace.client.cancelQueries()
    workspace.client.clear()
    client.setQueryData(['setup'], { required: false })
    client.setQueryData(['me'], user)
    setWorkspace({ client: createQueryClient(), revision })
  }, [client, workspace.client])
  useEffect(() => {
    const expired = () => setSession(null)
    window.addEventListener('hdns:unauthorized', expired)
    return () => window.removeEventListener('hdns:unauthorized', expired)
  }, [setSession])
  if (setup.error) return <div className="auth-loading"><ErrorState error={setup.error} retry={() => void setup.refetch()} /></div>
  if (setup.isPending || (!setup.data?.required && me.isPending)) return <div className="auth-loading"><Loading /></div>
  if (me.error && !setup.data?.required) return <div className="auth-loading"><ErrorState error={me.error} retry={() => void me.refetch()} /></div>
  return <AuthSessionContext.Provider value={{ setSession }}>{setup.data?.required || !me.data
    ? <AuthForm key={setup.data?.required ? 'setup' : 'login'} setup={!!setup.data?.required} />
    : <QueryClientProvider key={`${workspace.revision}:${me.data.id}`} client={workspace.client}>{children(me.data)}</QueryClientProvider>
  }</AuthSessionContext.Provider>
}

function AuthForm({ setup }: { setup: boolean }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const { setSession } = useAuthSession()
  const navigate = useNavigate()
  const toast = useToast()
  const mutation = useMutation({
    gcTime: 0,
    mutationFn: () => api<User>(setup ? '/setup' : '/auth/login', { method: 'POST', body: { username, password } }),
    onSuccess: user => {
      setSession(user)
      toast(setup ? 'Administrator account created. Connect your first DNS engine.' : 'Welcome back.')
      if (setup) navigate('/integrations', { state: { onboarding: true }, replace: true })
    },
    onError: (error: Error) => { if (!isCancelledRequest(error)) toast(error.message, 'error') },
  })
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (setup && password !== confirmation) { toast('Passwords do not match.', 'error'); return }
    mutation.mutate()
  }
  return <main className="auth-page"><div className="auth-brand"><span className="brand-mark"><ShieldCheck size={24} /></span><span>hdns<span className="brand-period">.</span></span></div><section className="auth-card"><div className="eyebrow">{setup ? 'WELCOME TO YOUR CONTROL PLANE' : 'YOUR NETWORK, IN FOCUS'}</div><h1>{setup ? 'A clearer view starts here.' : 'Welcome back.'}</h1><p>{setup ? 'Create your administrator account. Then connect AdGuard Home to bring your DNS activity into view.' : 'Sign in to manage your DNS infrastructure.'}</p>{setup && <div className="setup-steps"><span className="active">01 <b>Create account</b></span><ArrowRight size={14} /><span>02 <b>Connect engine</b></span></div>}<form onSubmit={submit}><fieldset disabled={mutation.isPending}><Field label="Username" hint={setup ? 'Between 3 and 64 characters.' : undefined}><input value={username} onChange={event => setUsername(event.target.value)} minLength={setup ? 3 : undefined} maxLength={64} required autoComplete="username" autoFocus /></Field><Field label="Password" hint={setup ? 'Use at least 12 characters.' : undefined}><input type="password" maxLength={256} value={password} onChange={event => setPassword(event.target.value)} minLength={setup ? 12 : undefined} required autoComplete={setup ? 'new-password' : 'current-password'} /></Field>{setup && <Field label="Confirm password"><input type="password" maxLength={256} value={confirmation} onChange={event => setConfirmation(event.target.value)} minLength={12} required autoComplete="new-password" /></Field>}<SaveButton pending={mutation.isPending} label={setup ? 'Create administrator account' : 'Sign in'} /></fieldset>{mutation.error && <p className="form-error" role="alert">{mutation.error.message}</p>}</form><div className="auth-security"><LockKeyhole size={14} /> Session-based access. Your credentials stay private.</div></section><p className="auth-footnote">DNS administration, without the noise.</p></main>
}
