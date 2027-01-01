import { Navigate, Route, Routes } from 'react-router-dom'
import { AuthGate } from './components/Auth'
import { Layout } from './components/Layout'
import { Dashboard } from './pages/Dashboard'
import { Queries } from './pages/Queries'
import { Devices } from './pages/Devices'
import { Filtering } from './pages/Filtering'
import { Policies } from './pages/Policies'
import { Integrations } from './pages/Integrations'
import { Settings } from './pages/Settings'

export function App() {
  return <AuthGate>{user => <Layout user={user}><Routes><Route path="/" element={<Dashboard />} /><Route path="/dashboard" element={<Navigate to="/" replace />} /><Route path="/analytics" element={<Dashboard analytics />} /><Route path="/queries" element={<Queries />} /><Route path="/devices" element={<Devices />} /><Route path="/filtering" element={<Filtering />} /><Route path="/policies" element={<Policies />} /><Route path="/integrations" element={<Integrations />} /><Route path="/settings" element={<Settings />} /><Route path="*" element={<Navigate to="/" replace />} /></Routes></Layout>}</AuthGate>
}
