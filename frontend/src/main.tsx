import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryClientProvider } from '@tanstack/react-query'
import { App } from './App'
import { createQueryClient } from './lib/queryClient'
import { ToastProvider } from './components/Toast'
import { preferredTheme } from './lib/theme'
import './styles.css'

const client = createQueryClient()
document.documentElement.dataset.theme = preferredTheme()

createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={client}><BrowserRouter><ToastProvider><App /></ToastProvider></BrowserRouter></QueryClientProvider></StrictMode>)
