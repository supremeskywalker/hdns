import { createContext, useCallback, useContext, useState, type ReactNode } from 'react'
import { CheckCircle2, AlertCircle, X } from 'lucide-react'

type ToastFn = (message: string, kind?: 'success' | 'error') => void
const ToastContext = createContext<ToastFn>(() => {})

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<{ id: number; message: string; kind: string }[]>([])
  const remove = useCallback((id: number) => setToasts(current => current.filter(toast => toast.id !== id)), [])
  const notify = useCallback<ToastFn>((message, kind = 'success') => {
    const id = Date.now() + Math.random()
    setToasts(current => [...current, { id, message, kind }])
    setTimeout(() => remove(id), 6500)
  }, [remove])
  return <ToastContext.Provider value={notify}>{children}<div className="toast-stack" aria-live="polite" aria-atomic="false">{toasts.map(toast => <div key={toast.id} className={`toast ${toast.kind}`} role={toast.kind === 'error' ? 'alert' : 'status'}>{toast.kind === 'error' ? <AlertCircle size={19} /> : <CheckCircle2 size={19} />}<span>{toast.message}</span><button className="icon-button" aria-label="Dismiss notification" onClick={() => remove(toast.id)}><X size={16} /></button></div>)}</div></ToastContext.Provider>
}

export const useToast = () => useContext(ToastContext)
