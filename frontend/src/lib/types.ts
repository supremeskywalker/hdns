export type Period = '24h' | '7d' | '30d'
export type User = { id: string; username: string }
export type Query = { id: string; integration_id: string; occurred_at: string; domain: string; client: string; record_type: string; blocked: boolean; elapsed_ms: number; response?: unknown }
export type Summary = {
  total_queries: number
  blocked_queries: number
  allowed_queries: number
  block_percentage: number
  queries_over_time: { time: string; queries: number; blocked: number }[]
  top_domains: { domain: string; queries: number }[]
  top_clients: { client: string; queries: number }[]
  top_blocked_domains: { domain: string; queries: number }[]
  recent_activity: Query[]
  integration_count: number
  last_sync: string | null
}
export type Device = { id: string; name: string; ip: string; policy_id: string | null; last_seen: string | null; queries: number; blocked: number }
export type Policy = { id: string; name: string; description: string; categories: string[]; rules: string[]; device_count: number }
export type FilterRule = { id: string; domain: string; kind: 'allow' | 'block'; created_at: string }
export type Integration = { id: string; name: string; engine: string; url: string; enabled: boolean; status: string; last_error: string | null; last_sync: string | null }
export type Settings = { retention_days: number; sync_interval_seconds: number; version: string }
export type Audit = { id: string; actor_id: string | null; action: string; entity: string; created_at: string }
