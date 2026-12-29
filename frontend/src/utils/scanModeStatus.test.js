import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getScanModeStatus } from './scanModeStatus.js'

test('reports idle, running, and failed scan states explicitly', () => {
  assert.equal(getScanModeStatus('tls_check').state, 'idle')
  assert.equal(getScanModeStatus('tls_check', { isRunning: true }).state, 'running')
  assert.equal(
    getScanModeStatus('tls_check', { error: 'Request failed' }).state,
    'failed',
  )
})

test('summarizes port and host outcomes without treating observations as vulnerabilities', () => {
  const ports = getScanModeStatus('port_scan', {
    result: { summary: { open: 2, unknown: 0 } },
  })
  const host = getScanModeStatus('host_check', {
    result: { online: false, status: 'Offline' },
  })

  assert.deepEqual([ports.state, ports.summary], ['review', '2 open ports'])
  assert.deepEqual([host.state, host.summary], ['review', 'Host is offline'])
})

test('highlights expiring TLS and partial full-scan results', () => {
  const tls = getScanModeStatus('tls_check', {
    result: { valid: true, days_until_expiry: 8 },
  })
  const fullScan = getScanModeStatus('full_scan', {
    result: { summary: { completed: 4, failed: 1, skipped: 1 } },
  })

  assert.equal(tls.summary, 'Expires in 8 days')
  assert.deepEqual([fullScan.state, fullScan.summary], ['review', '1 failed · 1 skipped'])
})

test('reports concise lookup and HTTP summaries', () => {
  assert.equal(
    getScanModeStatus('dns_lookup', {
      result: { records: { A: [{ value: '192.0.2.1' }], MX: [] } },
    }).summary,
    '1 record found',
  )
  assert.equal(
    getScanModeStatus('http_check', { result: { status_code: 503 } }).summary,
    'HTTP 503',
  )
})
