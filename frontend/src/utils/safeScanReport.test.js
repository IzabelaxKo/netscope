import assert from 'node:assert/strict'
import { test } from 'node:test'
import { redactScanForSharing } from './safeScanReport.js'

test('redacts network identifiers, DNS records, and diagnostic error details', () => {
  const redacted = redactScanForSharing({
    id: 8,
    asset_id: 3,
    status: 'completed',
    results_json: {
      scan_type: 'full_scan',
      asset_id: 3,
      asset_name: 'Internal service',
      raw_target: '192.168.1.20',
      modules: {
        dns_lookup: {
          domain: 'internal.test',
          records: { A: [{ value: '192.168.1.20' }] },
        },
        port_scan: {
          ports: [{
            port: 443,
            error: 'Connection to 192.168.1.20 failed.',
            headers: { Authorization: 'Bearer sensitive', Location: 'https://internal.test/' },
          }],
        },
      },
    },
  })

  assert.equal(redacted.asset_id, undefined)
  assert.equal(redacted.results_json.asset_name, '[Redacted]')
  assert.equal(redacted.results_json.raw_target, '[Redacted]')
  assert.equal(redacted.results_json.modules.dns_lookup.records, '[Redacted]')
  assert.equal(
    redacted.results_json.modules.port_scan.ports[0].error,
    'Diagnostic detail hidden in sharing-safe view.',
  )
  assert.equal(redacted.results_json.modules.port_scan.ports[0].port, '[Redacted]')
  assert.equal(
    redacted.results_json.modules.port_scan.ports[0].headers.Authorization,
    '[Redacted]',
  )
  assert.equal(
    redacted.results_json.modules.port_scan.ports[0].headers.Location,
    '[Redacted]',
  )
})

test('preserves reports with no recorded results without inventing data', () => {
  const redacted = redactScanForSharing({ id: 9, asset_id: 4, results_json: null })
  assert.equal(redacted.asset_id, undefined)
  assert.equal(redacted.results_json, null)
})
