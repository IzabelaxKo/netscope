import { SCAN_CATALOG } from '../constants/scans.js'

function normalizeResults(results) {
  if (!results) return null
  if (typeof results === 'string') {
    try {
      return JSON.parse(results)
    } catch {
      return null
    }
  }
  return results
}

export function getScanResults(scan) {
  return normalizeResults(scan?.results_json)
}

export function getScanType(scan) {
  const results = normalizeResults(scan?.results_json)
  const type = results?.scan_type || scan?.scan_type
  return typeof type === 'string' && type.trim() ? type.trim() : null
}

export function getScanTypeLabel(scan) {
  const type = getScanType(scan)
  if (!type) return 'Unknown'

  const catalogEntry = SCAN_CATALOG.find(
    (entry) => entry.mode === type || entry.id === type
  )
  if (catalogEntry) return catalogEntry.name

  return type
    .split(/[_-]/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

function formatTimestamp(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString()
}

function formatMs(value) {
  const number = Number(value)
  return Number.isFinite(number) ? `${number} ms` : '—'
}

function pushSection(lines, title) {
  lines.push('')
  lines.push(title)
  lines.push('-'.repeat(title.length))
}

function formatPortScan(lines, results) {
  const summary = results.summary || {}
  const ports = Array.isArray(results.ports) ? results.ports : []

  if (results.error) {
    lines.push(`Error: ${results.error}`)
  }

  pushSection(lines, 'Summary')
  lines.push(`Open ports: ${summary.open ?? 0}`)
  lines.push(`Closed ports: ${summary.closed ?? 0}`)
  lines.push(`Unknown ports: ${summary.unknown ?? 0}`)
  lines.push(`Total ports: ${summary.total ?? ports.length}`)
  lines.push(`Duration: ${formatMs(results.total_duration_ms)}`)

  pushSection(lines, 'Port results')
  if (!ports.length) {
    lines.push('No port results recorded.')
    return
  }

  const rows = ports.map((entry) => ({
    port: String(entry.port ?? '—'),
    state: String(entry.state ?? 'unknown'),
    response: formatMs(entry.response_time_ms),
    details: entry.error || 'TCP handshake succeeded',
  }))

  const portWidth = Math.max(4, ...rows.map((row) => row.port.length))
  const stateWidth = Math.max(5, ...rows.map((row) => row.state.length))
  const responseWidth = Math.max(8, ...rows.map((row) => row.response.length))

  lines.push(
    `${'PORT'.padEnd(portWidth)}  ${'STATE'.padEnd(stateWidth)}  ${'RESPONSE'.padEnd(responseWidth)}  DETAILS`
  )
  rows.forEach((row) => {
    lines.push(
      `${row.port.padEnd(portWidth)}  ${row.state.padEnd(stateWidth)}  ${row.response.padEnd(responseWidth)}  ${row.details}`
    )
  })
}

function formatHostCheck(lines, results) {
  pushSection(lines, 'Host check')
  lines.push(`Availability: ${results.status || (results.online ? 'Online' : 'Offline')}`)
  lines.push(`Response time: ${formatMs(results.response_time_ms)}`)
  lines.push(
    `Probe ports: ${
      Array.isArray(results.probe_ports) && results.probe_ports.length
        ? results.probe_ports.join(', ')
        : '—'
    }`
  )
  lines.push(`Timeout: ${results.timeout ?? '—'}s`)
  if (results.checked_at) {
    lines.push(`Checked at: ${formatTimestamp(results.checked_at)}`)
  }
}

function formatDnsLookup(lines, results) {
  if (results.error) {
    lines.push(`Error: ${results.error}`)
  }
  pushSection(lines, 'DNS lookup')
  lines.push(`Domain: ${results.domain || results.target || '—'}`)
  lines.push(`Duration: ${formatMs(results.duration_ms)}`)

  const records = results.records && typeof results.records === 'object' ? results.records : {}
  const recordTypes = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'TXT']

  recordTypes.forEach((type) => {
    pushSection(lines, `${type} records`)
    const entries = Array.isArray(records[type]) ? records[type] : []
    if (!entries.length) {
      lines.push('(none)')
      return
    }
    entries.forEach((entry) => {
      if (type === 'MX') {
        lines.push(`${entry.priority ?? '-'} ${entry.value} (TTL ${entry.ttl ?? '-'})`)
      } else {
        lines.push(`${entry.value} (TTL ${entry.ttl ?? '-'})`)
      }
    })
  })

  const errors = results.errors && typeof results.errors === 'object' ? results.errors : {}
  const errorEntries = Object.entries(errors)
  if (errorEntries.length) {
    pushSection(lines, 'Lookup warnings')
    errorEntries.forEach(([type, message]) => {
      lines.push(`${type}: ${message}`)
    })
  }
}

function formatHttpCheck(lines, results) {
  if (results.error) {
    lines.push(`Error: ${results.error}`)
  }
  pushSection(lines, 'HTTP check')
  lines.push(`URL: ${results.url || '—'}`)
  lines.push(`Final URL: ${results.final_url || results.url || '—'}`)
  lines.push(`Status code: ${results.status_code ?? '—'}`)
  lines.push(`Content type: ${results.content_type || '—'}`)
  lines.push(`Response time: ${formatMs(results.response_time_ms)}`)

  const redirects = Array.isArray(results.redirects) ? results.redirects : []
  pushSection(lines, 'Redirects')
  if (!redirects.length) {
    lines.push('(none)')
  } else {
    redirects.forEach((redirect, index) => {
      lines.push(
        `${index + 1}. ${redirect.status_code ?? '—'} ${redirect.url || '—'} -> ${redirect.location || '—'}`
      )
    })
  }

  const headers = results.headers && typeof results.headers === 'object' ? results.headers : {}
  const headerEntries = Object.entries(headers)
  pushSection(lines, 'Headers')
  if (!headerEntries.length) {
    lines.push('(none)')
  } else {
    headerEntries.forEach(([key, value]) => {
      lines.push(`${key}: ${value}`)
    })
  }
}

function formatTlsCheck(lines, results) {
  if (results.error) {
    lines.push(`Error: ${results.error}`)
  }
  pushSection(lines, 'TLS check')
  lines.push(`Hostname: ${results.hostname || '—'}`)
  lines.push(`Port: ${results.port ?? '—'}`)
  lines.push(`Valid: ${results.valid === true ? 'Yes' : results.valid === false ? 'No' : '—'}`)
  lines.push(`TLS version: ${results.tls_version || '—'}`)
  lines.push(`Expires at: ${results.expires_at || '—'}`)
  lines.push(`Days until expiry: ${results.days_until_expiry ?? '—'}`)
  lines.push(`Response time: ${formatMs(results.response_time_ms)}`)

  const subject = results.subject && typeof results.subject === 'object' ? results.subject : null
  pushSection(lines, 'Subject')
  if (!subject || Object.keys(subject).length === 0) {
    lines.push('(none)')
  } else {
    Object.entries(subject).forEach(([key, value]) => lines.push(`${key}: ${value}`))
  }

  const issuer = results.issuer && typeof results.issuer === 'object' ? results.issuer : null
  pushSection(lines, 'Issuer')
  if (!issuer || Object.keys(issuer).length === 0) {
    lines.push('(none)')
  } else {
    Object.entries(issuer).forEach(([key, value]) => lines.push(`${key}: ${value}`))
  }

  const san = Array.isArray(results.san) ? results.san : []
  pushSection(lines, 'Subject Alternative Names')
  if (!san.length) {
    lines.push('(none)')
  } else {
    san.forEach((value) => lines.push(value))
  }
}

function formatHostDiscovery(lines, results) {
  if (results.error) {
    lines.push(`Error: ${results.error}`)
  }

  const summary = results.summary || {}
  pushSection(lines, 'Host discovery')
  lines.push(`Network: ${results.network || '—'}`)
  lines.push(`Discovered hosts: ${summary.discovered ?? 0}`)
  lines.push(`Scanned hosts: ${summary.scanned_hosts ?? 0}`)
  lines.push(`Duration: ${formatMs(results.total_duration_ms)}`)

  const hosts = Array.isArray(results.hosts) ? results.hosts : []
  pushSection(lines, 'Discovered hosts')
  if (!hosts.length) {
    lines.push('No ARP replies received.')
    return
  }

  const rows = hosts.map((host) => ({
    ip: String(host.ip ?? '—'),
    mac: String(host.mac ?? '—'),
    hostname: String(host.hostname ?? '—'),
  }))
  const ipWidth = Math.max(10, ...rows.map((row) => row.ip.length))
  const macWidth = Math.max(11, ...rows.map((row) => row.mac.length))

  lines.push(
    `${'IP'.padEnd(ipWidth)}  ${'MAC'.padEnd(macWidth)}  HOSTNAME`
  )
  rows.forEach((row) => {
    lines.push(
      `${row.ip.padEnd(ipWidth)}  ${row.mac.padEnd(macWidth)}  ${row.hostname}`
    )
  })
}

function formatFullScan(lines, results) {
  if (results.error) {
    lines.push(`Error: ${results.error}`)
  }

  const summary = results.summary || {}
  pushSection(lines, 'Full scan summary')
  lines.push(`Completed modules: ${summary.completed ?? 0}`)
  lines.push(`Failed modules: ${summary.failed ?? 0}`)
  lines.push(`Skipped modules: ${summary.skipped ?? 0}`)
  lines.push(`Total modules: ${summary.total_modules ?? 0}`)
  lines.push(`Duration: ${formatMs(results.total_duration_ms)}`)

  const modules = results.modules && typeof results.modules === 'object' ? results.modules : {}
  const labels = [
    ['host_check', 'Host Checker'],
    ['port_scan', 'Port Scanner'],
    ['dns_lookup', 'DNS Lookup'],
    ['ptr_lookup', 'Reverse DNS (PTR)'],
    ['http_check', 'HTTP Checker'],
    ['tls_check', 'TLS Checker'],
    ['host_discovery', 'Host Discovery'],
  ]

  labels.forEach(([key, label]) => {
    const mod = modules[key]
    if (!mod) return
    if (mod.skipped) {
      pushSection(lines, `${label} (skipped)`)
      lines.push(`Reason: ${mod.reason || 'Skipped'}`)
      return
    }
    if (key === 'host_check') formatHostCheck(lines, mod)
    else if (key === 'port_scan') formatPortScan(lines, mod)
    else if (key === 'dns_lookup') formatDnsLookup(lines, mod)
    else if (key === 'ptr_lookup') {
      pushSection(lines, label)
      if (mod.error) lines.push(`Error: ${mod.error}`)
      lines.push(`IP: ${mod.ip || '—'}`)
      lines.push(`Hostnames: ${Array.isArray(mod.hostnames) && mod.hostnames.length ? mod.hostnames.join(', ') : '(none)'}`)
    } else if (key === 'http_check') formatHttpCheck(lines, mod)
    else if (key === 'tls_check') formatTlsCheck(lines, mod)
    else if (key === 'host_discovery') formatHostDiscovery(lines, mod)
  })
}

function flattenValue(value, prefix, lines) {
  if (value === null || value === undefined) {
    lines.push(`${prefix}: —`)
    return
  }

  if (Array.isArray(value)) {
    if (!value.length) {
      lines.push(`${prefix}: (none)`)
      return
    }
    value.forEach((item, index) => flattenValue(item, `${prefix}[${index}]`, lines))
    return
  }

  if (typeof value === 'object') {
    const entries = Object.entries(value)
    if (!entries.length) {
      lines.push(`${prefix}: (empty)`)
      return
    }
    entries.forEach(([key, item]) => {
      flattenValue(item, prefix ? `${prefix}.${key}` : key, lines)
    })
    return
  }

  lines.push(`${prefix}: ${value}`)
}

export function formatScanResults(scan) {
  const results = normalizeResults(scan?.results_json)
  const type = getScanType(scan)
  const lines = []

  lines.push('NetScope scan report')
  lines.push('====================')
  if (scan?.id != null) lines.push(`Scan run: #${scan.id}`)
  lines.push(`Scan type: ${getScanTypeLabel(scan)}`)
  if (results?.scan_name) lines.push(`Scan name: ${results.scan_name}`)
  lines.push(`Status: ${scan?.status || 'unknown'}`)

  if (results) {
    const assetId = results.asset_id ?? scan?.asset_id
    const assetLabel = results.asset_name
      ? `${results.asset_name} (#${assetId})`
      : `Asset #${assetId ?? '?'}`
    lines.push(`Asset: ${assetLabel}${results.asset_type ? ` · ${results.asset_type}` : ''}`)

    const target = results.raw_target || results.target
    if (target) {
      const resolved = results.resolved_ip && results.resolved_ip !== target
        ? `${target} → ${results.resolved_ip}`
        : target
      lines.push(`Target: ${resolved}`)
    }
  }

  lines.push(`Started: ${formatTimestamp(scan?.created_at)}`)
  lines.push(`Completed: ${formatTimestamp(scan?.completed_at)}`)

  if (!results) {
    pushSection(lines, 'Results')
    lines.push('No results recorded yet.')
    return lines.join('\n')
  }

  if (type === 'port_scan') {
    formatPortScan(lines, results)
  } else if (type === 'host_check') {
    formatHostCheck(lines, results)
  } else if (type === 'dns_lookup') {
    formatDnsLookup(lines, results)
  } else if (type === 'http_check') {
    formatHttpCheck(lines, results)
  } else if (type === 'tls_check') {
    formatTlsCheck(lines, results)
  } else if (type === 'host_discovery') {
    formatHostDiscovery(lines, results)
  } else if (type === 'full_scan') {
    formatFullScan(lines, results)
  } else {
    pushSection(lines, 'Results')
    flattenValue(results, '', lines)
  }

  pushSection(lines, 'Complete result data (JSON)')
  lines.push(JSON.stringify(results, null, 2))

  return lines.join('\n')
}
