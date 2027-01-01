import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import dgram from 'node:dgram'
import { unlinkSync } from 'node:fs'
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises'
import http from 'node:http'
import { createRequire } from 'node:module'
import net from 'node:net'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { createInterface } from 'node:readline'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const version = 'v1.0.3'
const releaseMetadata = `https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/tags/${version}`
const assets = {
  linux: {
    x64: ['AdGuardHome_linux_amd64.tar.gz', 'a0c599480f511178abec1fe1c05a7a7656a9772611618f1968243bd62ccabd2e'],
    arm64: ['AdGuardHome_linux_arm64.tar.gz', '87ccc0d235f4d6b1746ca173d4df9e6badda0a03ff91c499c4bf6d2df78cee45'],
  },
  win32: {
    x64: ['AdGuardHome_windows_amd64.zip', 'bf945559d2fa55ac5c61ed7b53a41e05e565cb6a3c6835169d4f5d1e1e1003b1'],
    arm64: ['AdGuardHome_windows_arm64.zip', '3a98ea07f746671e02c20b11709a33c3977dc4006fc6bc390fe68d2b7ae8b2e0'],
  },
}
const bcryptURL = 'https://registry.npmjs.org/bcryptjs/-/bcryptjs-3.0.3.tgz'
const bcryptIntegrity = 'GlF5wPWnSa/X5LKM1o0wz0suXIINz1iHRLvTS+sLyi7XPbe5ycmYI3DlZqVGZZtDgl4DmasFg7gOB3JYbphV5g=='
const loopback = '127.0.0.1'
const webPort = 18083
const dnsPort = 15353
const upstreamPort = 15354
const abort = new AbortController()
const children = new Set()
const sockets = new Set()
const secrets = new Set()
let workspace
let credentialsFile
let stopping = false

function rememberSecret(value) {
  if (!value) return
  secrets.add(value)
  secrets.add(encodeURIComponent(value))
  secrets.add(JSON.stringify(value).slice(1, -1))
  secrets.add(Buffer.from(value).toString('base64'))
}

function redact(line) {
  for (const secret of [...secrets].sort((left, right) => right.length - left.length)) {
    line = line.replaceAll(secret, '[REDACTED]')
  }
  return line
}

function killOwned(child, signal = 'SIGTERM') {
  if (!child.pid) return
  if (process.platform === 'win32' && (child.exitCode !== null || child.signalCode !== null)) return
  try {
    if (process.platform === 'win32') {
      const result = spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], {
        windowsHide: true, stdio: 'ignore', timeout: 10000,
      })
      if (result.status !== 0) child.kill('SIGKILL')
    } else {
      process.kill(-child.pid, signal)
    }
  } catch (error) {
    if (error.code !== 'ESRCH') {
      try { child.kill('SIGKILL') } catch {}
    }
  }
}

function start(command, args, options = {}) {
  abort.signal.throwIfAborted()
  const { output = false, capture = false, ...spawnOptions } = options
  const child = spawn(command, args, {
    windowsHide: true,
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...spawnOptions,
  })
  const record = { child, text: '', done: null }
  children.add(record)
  for (const stream of [child.stdout, child.stderr]) {
    if (output) {
      const lines = createInterface({ input: stream, crlfDelay: Infinity })
      lines.on('line', line => console.log(redact(line)))
    } else {
      stream.on('data', chunk => {
        if (capture && record.text.length < 65536) record.text += chunk.toString()
      })
    }
  }
  record.done = new Promise(resolve => {
    let spawnError
    child.once('error', error => { spawnError = error })
    child.once('close', (code, signal) => {
      children.delete(record)
      resolve({ code, signal, spawnError })
    })
  })
  return record
}

function interrupted() {
  return new Promise((resolve, reject) => {
    if (abort.signal.aborted) reject(abort.signal.reason)
    else abort.signal.addEventListener('abort', () => reject(abort.signal.reason), { once: true })
  })
}

async function run(command, args, options) {
  const record = start(command, args, options)
  const result = await Promise.race([record.done, interrupted()])
  if (result.spawnError) throw new Error(`Cannot start ${path.basename(command)}; check required tools on PATH`)
  if (result.code !== 0) throw new Error(`${path.basename(command)} failed (${result.signal ?? result.code})`)
  return record.text
}

async function download(url, limit, headers = {}) {
  const response = await fetch(url, {
    headers: { 'User-Agent': 'hdns-adguard-live-fixture', ...headers },
    signal: AbortSignal.any([abort.signal, AbortSignal.timeout(120000)]),
    redirect: url === releaseMetadata ? 'error' : 'follow',
  })
  assert.equal(new URL(response.url).protocol, 'https:', 'Downloads must use HTTPS')
  if (!response.ok) throw new Error(`Fixture download failed (HTTP ${response.status})`)
  const chunks = []
  let length = 0
  for await (const chunk of response.body) {
    length += chunk.length
    if (length > limit) throw new Error('Fixture download exceeded its size limit')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function provision() {
  const asset = assets[process.platform]?.[process.arch]
  assert.ok(asset, 'Supported platforms: Linux/Windows x64 or arm64; Node.js 20.3+ and tar required')
  const [name, digest] = asset
  const headers = process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}
  const metadata = JSON.parse((await download(releaseMetadata, 1024 * 1024, headers)).toString())
  assert.equal(metadata.tag_name, version, 'Unexpected official release tag')
  assert.equal(metadata.draft, false, 'Draft releases are not accepted')
  assert.equal(metadata.prerelease, false, 'Prereleases are not accepted')
  const published = metadata.assets.find(candidate => candidate.name === name)
  assert.equal(published?.digest, `sha256:${digest}`, 'Official release metadata differs from the pinned SHA256')
  const url = `https://github.com/AdguardTeam/AdGuardHome/releases/download/${version}/${name}`
  assert.equal(published.browser_download_url, url, 'Unexpected official release asset URL')
  const archive = await download(url, 32 * 1024 * 1024)
  assert.equal(createHash('sha256').update(archive).digest('hex'), digest, 'AdGuard archive SHA256 mismatch')
  const archivePath = path.join(workspace, name)
  await writeFile(archivePath, archive, { mode: 0o600, flag: 'wx' })
  const member = `AdGuardHome/AdGuardHome${process.platform === 'win32' ? '.exe' : ''}`
  const archiveMember = process.platform === 'linux' ? `./${member}` : member
  await run('tar', ['-xf', archivePath, '-C', workspace, archiveMember])
  const binary = path.join(workspace, member)
  if (process.platform !== 'win32') await chmod(binary, 0o700)
  const reportedVersion = await run(binary, ['--version'], { capture: true })
  assert.match(reportedVersion, /version v1\.0\.3(?:\s|$)/, 'Unexpected AdGuard executable version')
  console.log(`Verified official AdGuard Home ${version} (${name}, SHA256 ${digest}).`)

  const bcryptArchive = await download(bcryptURL, 1024 * 1024)
  assert.equal(createHash('sha512').update(bcryptArchive).digest('base64'), bcryptIntegrity, 'bcryptjs archive integrity mismatch')
  const bcryptPath = path.join(workspace, 'bcryptjs-3.0.3.tgz')
  await writeFile(bcryptPath, bcryptArchive, { mode: 0o600, flag: 'wx' })
  await run('tar', ['-xf', bcryptPath, '-C', workspace, 'package/umd/index.js', 'package/LICENSE'])
  const bcrypt = createRequire(import.meta.url)(path.join(workspace, 'package/umd/index.js'))
  return { binary, bcrypt }
}

async function bind(socket, port, udp = false) {
  sockets.add(socket)
  await new Promise((resolve, reject) => {
    const failed = () => reject(new Error(`Loopback port ${port} is unavailable; no existing process will be stopped`))
    socket.once('error', failed)
    const ready = () => {
      socket.removeListener('error', failed)
      socket.on('error', () => abort.abort(new Error(`Loopback fixture socket ${port} failed`)))
      resolve()
    }
    if (udp) socket.bind({ port, address: loopback, exclusive: true }, ready)
    else socket.listen({ port, host: loopback, exclusive: true }, ready)
  })
}

function closeSocket(socket) {
  return new Promise(resolve => {
    try { socket.close(resolve) } catch { resolve() }
    sockets.delete(socket)
  })
}

function answerQuery(server, query, remote) {
  if (remote.address !== loopback || query.length < 17 || query.readUInt16BE(4) !== 1 || (query[2] & 0xf8)) return
  let offset = 12
  while (offset < query.length && query[offset] !== 0) {
    const length = query[offset]
    if (length > 63 || offset + length + 1 >= query.length) return
    offset += length + 1
  }
  offset += 1
  if (offset + 4 > query.length) return
  const answerable = query.readUInt16BE(offset) === 1 && query.readUInt16BE(offset + 2) === 1
  const header = Buffer.alloc(12)
  header.writeUInt16BE(query.readUInt16BE(0), 0)
  header.writeUInt16BE(0x8080 | (query.readUInt16BE(2) & 0x0100), 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(answerable ? 1 : 0, 6)
  const answer = answerable ? Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42]) : Buffer.alloc(0)
  server.send(Buffer.concat([header, query.subarray(12, offset + 4), answer]), remote.port, remote.address, error => {
    if (error && !stopping) abort.abort(new Error('Synthetic DNS response failed'))
  })
}

function configuration(username, passwordHash) {
  return {
    schema_version: 35,
    http: { address: `${loopback}:${webPort}`, session_ttl: '1h', pprof: { enabled: false } },
    users: [{ name: username, password: passwordHash }],
    auth_attempts: 5,
    block_auth_min: 1,
    dns: {
      bind_hosts: [loopback], port: dnsPort,
      upstream_dns: [`${loopback}:${upstreamPort}`],
      bootstrap_dns: [`${loopback}:${upstreamPort}`],
      fallback_dns: [], upstream_dns_file: '',
      local_ptr_upstreams: [`${loopback}:${upstreamPort}`],
      use_private_ptr_resolvers: false, resolve_clients: false,
      serve_plain_dns: true, cache_enabled: false, hostsfile_enabled: false,
      ratelimit: 0, upstream_timeout: '2s',
    },
    filtering: {
      protection_enabled: true, filtering_enabled: true, blocking_mode: 'nxdomain',
      rewrites_enabled: false, safebrowsing_enabled: false, parental_enabled: false,
      safe_search: { enabled: false }, filters_update_interval: 0,
    },
    filters: [], whitelist_filters: [],
    user_rules: ['! HDNS isolated live test only', '||blocked.hdns-live.test^'],
    querylog: { enabled: true, file_enabled: true, interval: '24h', size_memory: 1000 },
    statistics: { enabled: false, interval: '24h' },
    clients: {
      runtime_sources: { whois: false, rdns: false, arp: false, dhcp: false, hosts: false },
      persistent: [],
    },
    dhcp: { enabled: false }, tls: { enabled: false },
  }
}

function request(endpoint, authorization) {
  return new Promise((resolve, reject) => {
    const request = http.get({
      host: loopback, port: webPort, path: `/control/${endpoint}`,
      headers: authorization ? { Authorization: authorization } : {},
      signal: abort.signal, agent: false,
    }, response => {
      let body = ''
      response.setEncoding('utf8')
      response.on('data', chunk => { body += chunk })
      response.once('error', reject)
      response.once('end', () => resolve({ status: response.statusCode, body }))
    })
    request.setTimeout(5000, () => request.destroy(new Error('Loopback HTTP timeout')))
    request.once('error', reject)
  })
}

async function ready(authorization) {
  const expires = Date.now() + 60000
  while (Date.now() < expires) {
    abort.signal.throwIfAborted()
    let response
    let anonymous
    let filtering
    try {
      response = await request('status', authorization)
      if (response.status === 200) {
        anonymous = await request('status')
        filtering = await request('filtering/status', authorization)
      }
    } catch {
      await delay(200, undefined, { signal: abort.signal })
      continue
    }
    if (response?.status === 200) {
      const status = JSON.parse(response.body)
      assert.equal(status.version, version, 'Unexpected running AdGuard version')
      assert.equal(status.running, true, 'AdGuard DNS is not running')
      assert.equal(status.protection_enabled, true, 'AdGuard protection must be enabled')
      assert.equal(status.dns_port, dnsPort, 'Unexpected AdGuard DNS port')
      assert.ok(status.dns_addresses.length > 0 && status.dns_addresses.every(address => address === loopback || address === `${loopback}:${dnsPort}`), 'AdGuard DNS must be loopback-only')
      assert.ok([401, 403].includes(anonymous.status), 'AdGuard must reject unauthenticated API requests')
      assert.equal(filtering.status, 200, 'Cannot check isolated filtering configuration')
      const filters = JSON.parse(filtering.body)
      assert.equal(filters.filters?.length ?? 0, 0, 'Remote filter subscriptions are forbidden')
      assert.equal(filters.whitelist_filters?.length ?? 0, 0, 'Remote allowlist subscriptions are forbidden')
      return
    }
    await delay(200, undefined, { signal: abort.signal })
  }
  throw new Error('Isolated AdGuard did not become ready on loopback within 60 seconds')
}

async function cleanup() {
  stopping = true
  const active = [...children]
  for (const { child } of active) killOwned(child)
  const force = setTimeout(() => {
    for (const { child } of active) killOwned(child, 'SIGKILL')
  }, 3000)
  try {
    await Promise.all(active.map(record => record.done))
  } finally {
    clearTimeout(force)
  }
  await Promise.all([...sockets].map(closeSocket))
  if (workspace) await rm(workspace, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
}

for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]]) {
  process.on(signal, () => {
    process.exitCode = code
    abort.abort(new Error(`Interrupted by ${signal}`))
  })
}
process.on('uncaughtException', () => abort.abort(new Error('Unexpected fixture exception')))
process.on('unhandledRejection', () => abort.abort(new Error('Unexpected fixture rejection')))
process.on('exit', () => {
  for (const { child } of children) killOwned(child, 'SIGKILL')
  if (credentialsFile) {
    try { unlinkSync(credentialsFile) } catch {}
  }
})

async function main() {
  assert.ok(assets[process.platform]?.[process.arch], 'Supported platforms: Linux/Windows x64 or arm64')
  const repo = await realpath(fileURLToPath(new URL('..', import.meta.url)))
  const temporaryRoot = await realpath(tmpdir())
  const relative = path.relative(repo, temporaryRoot)
  assert.ok(relative && (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)), 'Temporary fixture state must be outside the repository; change TMPDIR/TEMP')
  if (process.platform !== 'win32') process.umask(0o077)
  workspace = await mkdtemp(path.join(temporaryRoot, 'hdns-adguard-live-'))
  if (process.platform === 'win32') {
    const identity = await run('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { capture: true })
    const sid = identity.match(/S-1-5-[\d-]+/)?.[0]
    assert.ok(sid, 'Cannot determine the Windows user SID for private fixture permissions')
    await run('icacls.exe', [workspace, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F'])
  } else {
    await chmod(workspace, 0o700)
  }
  for (const value of [process.env.DATABASE_URL, process.env.PGPASSWORD, process.env.GITHUB_TOKEN]) rememberSecret(value)
  if (process.env.DATABASE_URL) {
    try { rememberSecret(decodeURIComponent(new URL(process.env.DATABASE_URL).password)) } catch {}
  }

  const upstream = dgram.createSocket('udp4')
  upstream.on('message', (query, remote) => answerQuery(upstream, query, remote))
  await bind(upstream, upstreamPort, true)
  const reservations = [net.createServer(), net.createServer(), dgram.createSocket('udp4')]
  await bind(reservations[0], webPort)
  await bind(reservations[1], dnsPort)
  await bind(reservations[2], dnsPort, true)

  const { binary, bcrypt } = await provision()
  const username = `hdns-live-${randomBytes(12).toString('hex')}`
  const password = randomBytes(32).toString('hex')
  const passwordHash = bcrypt.hashSync(password, 10)
  const authorization = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`
  for (const secret of [username, password, passwordHash, authorization, authorization.slice(6)]) rememberSecret(secret)
  credentialsFile = path.join(workspace, 'credentials.json')
  const configFile = path.join(workspace, 'AdGuardHome.yaml')
  const workDir = path.join(workspace, 'work')
  await mkdir(workDir, { mode: 0o700 })
  await writeFile(credentialsFile, JSON.stringify({ username, password, url: `http://${loopback}:${webPort}`, dns_address: `${loopback}:${dnsPort}` }), { mode: 0o600, flag: 'wx' })
  await writeFile(configFile, JSON.stringify(configuration(username, passwordHash)), { mode: 0o600, flag: 'wx' })
  await run(binary, ['--config', configFile, '--work-dir', workDir, '--check-config', '--no-check-update', '--no-permcheck'])
  await Promise.all(reservations.map(closeSocket))
  const adguard = start(binary, ['--config', configFile, '--work-dir', workDir, '--web-addr', `${loopback}:${webPort}`, '--no-check-update', '--no-permcheck'])
  void adguard.done.then(() => {
    if (!stopping) abort.abort(new Error('Owned AdGuard process exited before fixture completion'))
  })
  await ready(authorization)
  console.log('Isolated AdGuard ready: web 127.0.0.1:18083, DNS 127.0.0.1:15353, synthetic upstream 127.0.0.1:15354; no remote filters or DNS.')
  const env = { ...process.env, HDNS_LIVE_ADGUARD: '1', HDNS_LIVE_ADGUARD_CREDENTIALS: credentialsFile }
  if (process.platform === 'win32' && !env.CARGO_TARGET_DIR) env.CARGO_TARGET_DIR = path.join(temporaryRoot, 'hdns-target-adguard-ci')
  await run('cargo', ['test', '--locked', '--manifest-path', 'backend/Cargo.toml', '--test', 'adguard_live', '--', '--ignored', '--nocapture'], { cwd: repo, env, output: true })
  console.log('PASS: real AdGuard live fixture completed; cleaning owned processes and private temporary state.')
}

const deadline = setTimeout(() => abort.abort(new Error('Live fixture exceeded its 20-minute deadline')), 20 * 60 * 1000)
try {
  await main()
} catch (error) {
  console.error(`FAIL: ${redact(abort.signal.reason?.message ?? error.message)}`)
  if (!process.exitCode) process.exitCode = 1
} finally {
  clearTimeout(deadline)
  try {
    await cleanup()
  } catch {
    console.error('FAIL: private fixture cleanup failed; remove the hdns-adguard-live-* directory from the OS temporary directory.')
    if (!process.exitCode) process.exitCode = 1
  }
}
