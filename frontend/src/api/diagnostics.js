import { apiFetch } from './client.js'

export function parsePortsInput(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    return { ports: null, error: 'Enter at least one TCP port between 1 and 65535.' }
  }

  const tokens = rawInput
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean)

  if (tokens.length === 0) {
    return { ports: null, error: 'Enter at least one TCP port between 1 and 65535.' }
  }

  const parsed = []
  const seen = new Set()

  for (const token of tokens) {
    if (!/^\d+$/.test(token)) {
      return {
        ports: null,
        error: `Invalid port "${token}". Provide explicit port numbers separated by commas or spaces.`,
      }
    }
    const port = Number(token)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        ports: null,
        error: `Port "${token}" is out of range. Ports must be between 1 and 65535.`,
      }
    }
    if (!seen.has(port)) {
      seen.add(port)
      parsed.push(port)
    }
  }

  return { ports: parsed, error: '' }
}

async function postDiagnostics(path, payload) {
  return apiFetch(path, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function runAssetPortScan(assetId, { ports, timeout, maxWorkers }) {
  return postDiagnostics(`/assets/${assetId}/port_scan`, {
    ports,
    timeout,
    max_workers: maxWorkers,
  })
}

export function runAssetHostCheck(assetId, { ports, timeout }) {
  return postDiagnostics(`/assets/${assetId}/host_check`, {
    ports,
    timeout,
  })
}

export function runAssetDnsLookup(assetId, { timeout }) {
  return postDiagnostics(`/assets/${assetId}/dns_lookup`, {
    timeout,
  })
}

export function runAssetHttpCheck(assetId, { url, timeout }) {
  return postDiagnostics(`/assets/${assetId}/http_check`, {
    url,
    timeout,
  })
}

export function runAssetTlsCheck(assetId, { port, timeout }) {
  return postDiagnostics(`/assets/${assetId}/tls_check`, {
    port,
    timeout,
  })
}

export function runAssetHostDiscovery(assetId, { network, timeout }) {
  return postDiagnostics(`/assets/${assetId}/host_discovery`, {
    ...(network ? { network } : {}),
    timeout,
  })
}

export function runAssetFullScan(assetId, {
  ports,
  probePorts,
  tlsPort,
  url,
  timeout,
  maxWorkers,
  profile,
  modules,
}) {
  return postDiagnostics(`/assets/${assetId}/full_scan`, {
    ports,
    probe_ports: probePorts,
    tls_port: tlsPort,
    ...(url ? { url } : {}),
    timeout,
    max_workers: maxWorkers,
    ...(profile ? { profile } : {}),
    ...(modules ? { modules } : {}),
  })
}

export function listAssetScanSchedules(assetId) {
  return apiFetch(`/assets/${assetId}/scan_schedules`)
}

export function createAssetScanSchedule(assetId, payload) {
  return postDiagnostics(`/assets/${assetId}/scan_schedules`, payload)
}

export function updateScanSchedule(scheduleId, payload) {
  return apiFetch(`/scan_schedules/${scheduleId}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export function deleteScanSchedule(scheduleId) {
  return apiFetch(`/scan_schedules/${scheduleId}`, {
    method: 'DELETE',
  })
}

export function runScanSchedule(scheduleId) {
  return postDiagnostics(`/scan_schedules/${scheduleId}/run`, {})
}
