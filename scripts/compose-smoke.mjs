import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFile, writeFile, unlink } from 'node:fs/promises'

const base = new URL(process.env.HDNS_SMOKE_URL ?? 'http://localhost:8080')
const stateFile = process.env.HDNS_SMOKE_STATE
if (!['localhost', '127.0.0.1', '[::1]'].includes(base.hostname) || !stateFile) {
  throw new Error('Smoke tests require a loopback URL and HDNS_SMOKE_STATE outside the repository.')
}
const resume = process.argv.includes('--after-restart')
let cookie = ''

async function request(method, path, body, expected = 200, authenticated = true) {
  const response = await fetch(new URL(`/api/v1${path}`, base), {
    method,
    redirect: 'error',
    signal: AbortSignal.timeout(25000),
    headers: {
      'Content-Type': 'application/json',
      'X-HDNS-Request': '1',
      ...(authenticated && cookie ? { Cookie: cookie } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  assert.equal(response.status, expected, `${method} ${path}: unexpected HTTP status`)
  const text = await response.text()
  return { data: text ? JSON.parse(text) : null, cookie: response.headers.get('set-cookie') }
}

if (resume) {
  const saved = JSON.parse(await readFile(stateFile, 'utf8'))
  cookie = saved.cookie
  assert.equal((await request('GET', '/setup')).data.required, false)
  assert.equal((await request('GET', '/auth/me')).data.username, saved.username)
  const rules = (await request('GET', '/filtering?kind=all')).data
  assert.ok(rules.some(rule => rule.id === saved.ruleId && rule.domain === 'persistence.example'))
  await request('POST', `/integrations/${saved.integrationId}/test`, {}, 400)
  await request('DELETE', `/integrations/${saved.integrationId}`, undefined, 204)
  await request('DELETE', `/filtering/${saved.ruleId}`, undefined, 204)
  await request('POST', '/auth/logout', {})
  await request('GET', '/dashboard', undefined, 401)
  await unlink(stateFile)
  console.log('PASS: restart preserves administrator, session, migrations, encryption key volume and filtering data.')
} else {
  assert.equal(process.env.HDNS_SMOKE_ALLOW_SETUP, '1', 'Explicit permission required for disposable first-run setup.')
  assert.equal((await request('GET', '/setup')).data.required, true, 'Refusing to mutate an initialized installation.')
  await request('GET', '/dashboard', undefined, 401, false)
  const username = `smoke-${randomBytes(5).toString('hex')}`
  const password = randomBytes(24).toString('base64url')
  const created = await request('POST', '/setup', { username, password })
  assert.ok(created.cookie?.includes('HttpOnly'))
  assert.ok(created.cookie?.includes('SameSite=Strict'))
  cookie = created.cookie.split(';')[0]
  assert.equal((await request('GET', '/auth/me')).data.username, username)
  const dashboard = (await request('GET', '/dashboard')).data
  assert.equal(dashboard.total_queries, 0)
  assert.equal(dashboard.blocked_queries, 0)
  assert.equal((await request('GET', '/analytics?period=7d&interval=day')).data.total_queries, 0)
  assert.equal((await request('GET', '/queries?page=1&page_size=20')).data.total, 0)
  const csrf = await fetch(new URL('/api/v1/settings', base), {
    method: 'PUT', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({ retention_days: 30, sync_interval_seconds: 60 }),
  })
  assert.equal(csrf.status, 403)
  const policy = (await request('POST', '/policies', { name: 'Smoke policy', description: '', categories: [], rules: ['tracker.example'] }, 201)).data
  const device = (await request('POST', '/devices', { name: 'Smoke device', ip: '192.0.2.123', policy_id: policy.id }, 201)).data
  await request('PUT', `/devices/${device.id}`, { name: 'Updated smoke device', ip: '192.0.2.123', policy_id: policy.id })
  await request('DELETE', `/policies/${policy.id}`, undefined, 409)
  await request('DELETE', `/devices/${device.id}`, undefined, 204)
  await request('DELETE', `/policies/${policy.id}`, undefined, 204)
  const rule = (await request('POST', '/filtering', { domain: 'Smoke.Example.', kind: 'block' }, 201)).data
  assert.equal(rule.domain, 'smoke.example')
  assert.equal((await request('GET', '/filtering?kind=all')).data.length, 1)
  assert.equal((await request('GET', '/filtering?kind=block')).data.length, 1)
  await request('GET', '/filtering?kind=invalid', undefined, 400)
  await request('PUT', `/filtering/${rule.id}`, { domain: 'persistence.example', kind: 'allow' })
  assert.equal((await request('GET', '/filtering?kind=allow&search=persistence')).data[0].id, rule.id)
  const integration = (await request('POST', '/integrations', {
    name: 'Unreachable isolated engine', engine: 'adguard_home', url: 'http://127.0.0.1:9', username: 'test', password: 'synthetic-test-only',
  }, 201)).data
  assert.equal(integration.password, undefined)
  assert.equal(integration.credentials, undefined)
  await request('POST', `/integrations/${integration.id}/test`, {}, 400)
  await request('POST', `/integrations/${integration.id}/apply`, { confirm: false }, 400)
  await request('PUT', `/integrations/${integration.id}`, { enabled: false })
  const settings = (await request('GET', '/settings')).data
  await request('PUT', '/settings', { retention_days: settings.retention_days, sync_interval_seconds: settings.sync_interval_seconds })
  assert.ok((await request('GET', '/audit')).data.some(event => event.action === 'filtering.update'))
  await request('POST', '/auth/logout', {})
  await request('GET', '/auth/me', undefined, 401)
  const login = await request('POST', '/auth/login', { username, password })
  const previousCookie = cookie
  cookie = login.cookie.split(';')[0]
  assert.notEqual(cookie, previousCookie)
  await writeFile(stateFile, JSON.stringify({ username, cookie, ruleId: rule.id, integrationId: integration.id }), { mode: 0o600, flag: 'wx' })
  console.log('PASS: first-run setup, cookies, CSRF, real PostgreSQL-backed CRUD, analytics empty states, integration errors and logout/login.')
}
