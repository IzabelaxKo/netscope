function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function completed(label, summary) {
  return { state: 'completed', label, summary }
}

function review(summary) {
  return { state: 'review', label: 'Review', summary }
}

export function getScanModeStatus(mode, { result, error, isRunning = false } = {}) {
  if (isRunning) {
    return { state: 'running', label: 'Running', summary: 'In progress' }
  }
  if (error || result?.error) {
    return { state: 'failed', label: 'Failed', summary: 'Run did not complete' }
  }
  if (!isObject(result)) {
    return { state: 'idle', label: 'Not run', summary: '' }
  }

  if (mode === 'full_scan') {
    if (!isObject(result.summary)) return review('No module summary returned')
    const summary = result.summary
    if (!['completed', 'failed', 'skipped', 'total_modules'].some((key) => key in summary)) {
      return review('No module summary returned')
    }
    const failed = Number(summary.failed) || 0
    const skipped = Number(summary.skipped) || 0
    if (failed || skipped) {
      return review(`${failed} failed · ${skipped} skipped`)
    }
    return completed('Completed', `${Number(summary.completed) || 0} checks completed`)
  }

  if (mode === 'port_scan') {
    if (!isObject(result.summary)) return review('No port summary returned')
    const summary = result.summary
    if (!['open', 'closed', 'unknown', 'total'].some((key) => key in summary)) {
      return review('No port summary returned')
    }
    const open = Number(summary.open) || 0
    const unknown = Number(summary.unknown) || 0
    if (open) return review(`${open} open port${open === 1 ? '' : 's'}`)
    if (unknown) return review(`${unknown} port${unknown === 1 ? '' : 's'} unknown`)
    return completed('Completed', 'No open ports observed')
  }

  if (mode === 'host_check') {
    if (typeof result.online !== 'boolean' && !result.status) {
      return review('No host status reported')
    }
    const status = String(result.status || '').toLowerCase()
    const online = typeof result.online === 'boolean' ? result.online : status === 'online'
    if (typeof result.online !== 'boolean' && !['online', 'offline'].includes(status)) {
      return review('No host status reported')
    }
    return online
      ? completed('Online', `Online · ${result.response_time_ms ?? '—'} ms`)
      : review('Host is offline')
  }

  if (mode === 'dns_lookup') {
    const records = isObject(result.records) ? result.records : {}
    const count = Object.values(records).reduce(
      (total, entries) => total + (Array.isArray(entries) ? entries.length : 0),
      0,
    )
    return count
      ? completed('Completed', `${count} record${count === 1 ? '' : 's'} found`)
      : review('No DNS records returned')
  }

  if (mode === 'http_check') {
    if (result.status_code == null) return review('No HTTP response')
    const statusCode = Number(result.status_code)
    if (!Number.isFinite(statusCode)) return review('No HTTP response')
    return statusCode >= 400
      ? review(`HTTP ${statusCode}`)
      : completed('Completed', `HTTP ${statusCode}`)
  }

  if (mode === 'tls_check') {
    if (result.valid === false) return review('Certificate needs review')
    const daysUntilExpiry = result.days_until_expiry == null
      ? Number.NaN
      : Number(result.days_until_expiry)
    if (Number.isFinite(daysUntilExpiry)) {
      if (daysUntilExpiry <= 14) return review(`Expires in ${daysUntilExpiry} days`)
      return completed('Valid', `Valid · ${daysUntilExpiry} days left`)
    }
    return result.valid === true
      ? completed('Valid', 'Certificate valid')
      : review('No certificate result')
  }

  if (mode === 'host_discovery') {
    const hasSummary = isObject(result.summary) &&
      result.summary.discovered != null &&
      Number.isFinite(Number(result.summary.discovered))
    if (!Array.isArray(result.hosts) && !hasSummary) {
      return review('No discovery results returned')
    }
    const count = Array.isArray(result.hosts) ? result.hosts.length : Number(result.summary.discovered)
    return completed('Completed', `${count} host${count === 1 ? '' : 's'} found`)
  }

  return completed('Completed', 'Results available')
}
