import { getScanResults } from './scanReport.js'

const PRIVATE_RESULT_KEYS = new Set([
  'asset_id',
  'asset_name',
  'asset_type',
  'address',
  'domain',
  'final_url',
  'host',
  'hostname',
  'hostnames',
  'issuer',
  'ip',
  'network',
  'port',
  'probe_ports',
  'raw_target',
  'records',
  'resolved_ip',
  'reverse_name',
  'san',
  'subject',
  'target',
  'url',
])

function redactValue(value, key = '') {
  const normalizedKey = key.toLowerCase()
  if (PRIVATE_RESULT_KEYS.has(normalizedKey)) return '[Redacted]'
  if (normalizedKey === 'error') {
    return value ? 'Diagnostic detail hidden in sharing-safe view.' : value
  }
  if (Array.isArray(value)) return value.map((item) => redactValue(item))
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([childKey, childValue]) => {
        const normalizedChildKey = childKey.toLowerCase()
        if ([
          'authorization',
          'cookie',
          'location',
          'proxy-authorization',
          'server',
          'set-cookie',
        ].includes(normalizedChildKey)) {
          return [childKey, '[Redacted]']
        }
        return [childKey, redactValue(childValue, childKey)]
      }),
    )
  }
  return value
}

export function redactScanForSharing(scan) {
  const results = getScanResults(scan)
  if (!results) return { ...scan, asset_id: undefined, results_json: null }
  const redactedResults = redactValue(results)
  if (redactedResults.scan_name) redactedResults.scan_name = 'Scan'
  return {
    ...scan,
    asset_id: undefined,
    results_json: redactedResults,
  }
}
