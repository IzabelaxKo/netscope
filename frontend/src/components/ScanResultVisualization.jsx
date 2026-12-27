import { getSecurityAssessment } from '../utils/securityScore.js'

const DNS_RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'TXT']

const FULL_SCAN_MODULE_LABELS = {
  host_check: 'Host checker',
  port_scan: 'Port scanner',
  dns_lookup: 'DNS lookup',
  ptr_lookup: 'Reverse DNS',
  http_check: 'HTTP checker',
  tls_check: 'TLS checker',
}

function toCount(value, fallback = 0) {
  if (value === null || value === undefined || value === '') return fallback
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback
}

function formatValue(value) {
  if (value === null || value === undefined || value === '') return '—'
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return String(value)
  }
  return JSON.stringify(value)
}

function formatDuration(value) {
  if (value === null || value === undefined || value === '') return '—'
  const duration = Number(value)
  return Number.isFinite(duration) ? `${duration.toFixed(1)} ms` : '—'
}

function MetricGrid({ items }) {
  return (
    <div className="scan-result-metrics">
      {items.map((item) => (
        <div className="scan-result-metric" key={item.label}>
          <span>{item.label}</span>
          <strong className={item.tone ? `is-${item.tone}` : ''}>{item.value}</strong>
        </div>
      ))}
    </div>
  )
}

function BarChart({ title, items, emptyMessage }) {
  const maxValue = Math.max(1, ...items.map((item) => item.value))

  return (
    <section className="scan-result-card" aria-label={title}>
      <h4>{title}</h4>
      {items.length ? (
        <div className="scan-result-bars">
          {items.map((item) => (
            <div className="scan-result-bar-row" key={item.label}>
              <span>{item.label}</span>
              <div
                className="scan-result-bar-track"
                role="meter"
                aria-label={item.label}
                aria-valuemin={0}
                aria-valuemax={maxValue}
                aria-valuenow={item.value}
              >
                <span
                  className={`scan-result-bar-fill is-${item.tone || 'blue'}`}
                  style={{ width: `${(item.value / maxValue) * 100}%` }}
                />
              </div>
              <strong>{item.value}</strong>
            </div>
          ))}
        </div>
      ) : (
        <p className="scan-result-empty">{emptyMessage || 'No chart data recorded.'}</p>
      )}
    </section>
  )
}

function ResultTable({ title, columns, rows, emptyMessage }) {
  return (
    <section className="scan-result-card">
      <h4>{title}</h4>
      {rows.length ? (
        <div className="scan-result-table-wrap">
          <table className="scan-result-table">
            <thead>
              <tr>{columns.map((column) => <th key={column}>{column}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.key}>
                  {row.cells.map((cell, index) => <td key={`${row.key}-${index}`}>{cell}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="scan-result-empty">{emptyMessage || 'No results recorded.'}</p>
      )}
    </section>
  )
}

function ScanError({ message }) {
  return message ? <p className="scan-result-error" role="alert">{message}</p> : null
}

function PortScanResults({ results }) {
  const ports = Array.isArray(results.ports) ? results.ports : []
  const summary = results.summary && typeof results.summary === 'object' ? results.summary : {}
  const countState = (state) =>
    toCount(summary[state], ports.filter((port) => port.state === state).length)
  const states = [
    { label: 'Open', value: countState('open'), tone: 'green' },
    { label: 'Closed', value: countState('closed'), tone: 'red' },
    { label: 'Unknown', value: countState('unknown'), tone: 'yellow' },
  ]

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          { label: 'Open ports', value: countState('open'), tone: 'green' },
          { label: 'Closed ports', value: countState('closed'), tone: 'red' },
          { label: 'Unknown ports', value: countState('unknown'), tone: 'yellow' },
          { label: 'Duration', value: formatDuration(results.total_duration_ms) },
        ]}
      />
      <BarChart title="Port state distribution" items={states} />
      <ResultTable
        title="Port results"
        columns={['Port', 'State', 'Response', 'Details']}
        rows={ports.map((port, index) => ({
          key: `${port.port ?? 'port'}-${index}`,
          cells: [
            formatValue(port.port),
            formatValue(port.state),
            formatDuration(port.response_time_ms),
            formatValue(port.error || 'TCP handshake succeeded'),
          ],
        }))}
      />
    </>
  )
}

function HostCheckResults({ results }) {
  const online = results.online === true
  const status = results.status || (online ? 'Online' : 'Offline')

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          { label: 'Availability', value: status, tone: online ? 'green' : 'red' },
          { label: 'Response time', value: formatDuration(results.response_time_ms) },
          {
            label: 'Probe ports',
            value: Array.isArray(results.probe_ports) ? results.probe_ports.join(', ') : '—',
          },
          { label: 'Timeout', value: results.timeout == null ? '—' : `${results.timeout} s` },
        ]}
      />
    </>
  )
}

function DnsResults({ results }) {
  const records = results.records && typeof results.records === 'object' ? results.records : {}
  const recordTypes = [...DNS_RECORD_TYPES, ...Object.keys(records).filter((type) => !DNS_RECORD_TYPES.includes(type))]
  const chartItems = recordTypes.map((type) => ({
    label: type,
    value: Array.isArray(records[type]) ? records[type].length : 0,
    tone: 'blue',
  }))
  const rows = recordTypes.flatMap((type) =>
    (Array.isArray(records[type]) ? records[type] : []).map((record, index) => ({
      key: `${type}-${index}`,
      cells: [
        type,
        formatValue(record.value),
        formatValue(record.priority),
        formatValue(record.ttl),
      ],
    })),
  )
  const warnings = results.errors && typeof results.errors === 'object'
    ? Object.entries(results.errors)
    : []

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          { label: 'Domain', value: formatValue(results.domain || results.target) },
          { label: 'Records found', value: rows.length, tone: 'blue' },
          { label: 'Duration', value: formatDuration(results.duration_ms) },
          { label: 'Warnings', value: warnings.length, tone: warnings.length ? 'yellow' : 'green' },
        ]}
      />
      <BarChart title="DNS records by type" items={chartItems} />
      <ResultTable
        title="DNS records"
        columns={['Type', 'Value', 'Priority', 'TTL']}
        rows={rows}
        emptyMessage="No DNS records were returned."
      />
      {warnings.length > 0 && (
        <ResultTable
          title="Lookup warnings"
          columns={['Record type', 'Warning']}
          rows={warnings.map(([type, warning]) => ({
            key: type,
            cells: [type, formatValue(warning)],
          }))}
        />
      )}
    </>
  )
}

function HttpResults({ results }) {
  const redirects = Array.isArray(results.redirects) ? results.redirects : []
  const headers = results.headers && typeof results.headers === 'object'
    ? Object.entries(results.headers)
    : []

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          {
            label: 'HTTP status',
            value: results.status_code == null ? 'No response' : String(results.status_code),
            tone: results.status_code >= 200 && results.status_code < 400 ? 'green' : 'yellow',
          },
          { label: 'Response time', value: formatDuration(results.response_time_ms) },
          { label: 'Redirects', value: redirects.length },
          { label: 'Content type', value: formatValue(results.content_type) },
        ]}
      />
      <ResultTable
        title="Redirect chain"
        columns={['#', 'Status', 'From', 'Location']}
        rows={redirects.map((redirect, index) => ({
          key: `${index}-${redirect.url || ''}`,
          cells: [
            String(index + 1),
            formatValue(redirect.status_code),
            formatValue(redirect.url),
            formatValue(redirect.location),
          ],
        }))}
        emptyMessage="No redirects were recorded."
      />
      {headers.length > 0 && (
        <ResultTable
          title="Response headers"
          columns={['Header', 'Value']}
          rows={headers.map(([name, value]) => ({
            key: name,
            cells: [name, formatValue(value)],
          }))}
        />
      )}
    </>
  )
}

function TlsResults({ results }) {
  const valid = results.valid === true
  const issuer = results.issuer && typeof results.issuer === 'object'
    ? Object.entries(results.issuer)
    : []
  const subject = results.subject && typeof results.subject === 'object'
    ? Object.entries(results.subject)
    : []
  const san = Array.isArray(results.san) ? results.san : []

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          { label: 'Certificate', value: valid ? 'Valid' : 'Invalid or unavailable', tone: valid ? 'green' : 'red' },
          { label: 'TLS version', value: formatValue(results.tls_version) },
          { label: 'Expires', value: formatValue(results.expires_at) },
          {
            label: 'Days to expiry',
            value: results.days_until_expiry == null ? '—' : String(results.days_until_expiry),
            tone:
              results.days_until_expiry != null &&
              Number.isFinite(Number(results.days_until_expiry)) &&
              results.days_until_expiry <= 30
                ? 'yellow'
                : 'green',
          },
          { label: 'Response time', value: formatDuration(results.response_time_ms) },
          { label: 'Port', value: formatValue(results.port) },
        ]}
      />
      <ResultTable
        title="Certificate identity"
        columns={['Field', 'Value']}
        rows={[
          ...subject.map(([key, value]) => ({ key: `subject-${key}`, cells: [`Subject · ${key}`, formatValue(value)] })),
          ...issuer.map(([key, value]) => ({ key: `issuer-${key}`, cells: [`Issuer · ${key}`, formatValue(value)] })),
          ...san.map((name, index) => ({ key: `san-${index}`, cells: ['Alternative name', formatValue(name)] })),
        ]}
        emptyMessage="No certificate identity details were returned."
      />
    </>
  )
}

function HostDiscoveryResults({ results }) {
  const hosts = Array.isArray(results.hosts) ? results.hosts : []
  const summary = results.summary && typeof results.summary === 'object' ? results.summary : {}
  const discovered = toCount(summary.discovered, hosts.length)
  const scanned = toCount(summary.scanned_hosts, 0)

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          { label: 'Discovered hosts', value: discovered, tone: 'green' },
          { label: 'Scanned targets', value: scanned },
          { label: 'Duration', value: formatDuration(results.total_duration_ms) },
          { label: 'Network', value: formatValue(results.network) },
        ]}
      />
      <BarChart
        title="Discovery coverage"
        items={[
          { label: 'Scanned', value: scanned, tone: 'blue' },
          { label: 'Discovered', value: discovered, tone: 'green' },
        ]}
      />
      <ResultTable
        title="Discovered hosts"
        columns={['IP address', 'Hostname', 'MAC address']}
        rows={hosts.map((host, index) => ({
          key: `${host.ip || 'host'}-${index}`,
          cells: [
            formatValue(host.ip),
            formatValue(host.hostname || (Array.isArray(host.hostnames) ? host.hostnames.join(', ') : null)),
            formatValue(host.mac),
          ],
        }))}
        emptyMessage="No hosts were discovered."
      />
    </>
  )
}

function SecurityScore({ scanType, results }) {
  const assessment = getSecurityAssessment(scanType, results)
  const { checks, passedCount, totalCount, score } = assessment
  const scoreTone = score === null ? 'unavailable' : score >= 85 ? 'good' : score >= 65 ? 'warning' : 'poor'

  return (
    <section className={`security-score-panel is-${scoreTone}`} aria-labelledby="security-score-title">
      <div
        className="security-score-gauge"
        role="img"
        aria-label={score === null ? 'Security score unavailable' : `Rule-based score ${score} out of 100`}
        style={{ '--score-angle': `${(score || 0) * 3.6}deg` }}
      >
        <div className="security-score-gauge-inner">
          <strong>{score === null ? 'N/A' : score}</strong>
          {score !== null && <span>/100</span>}
        </div>
      </div>

      <div className="security-score-content">
        <div className="security-score-heading">
          <div>
            <p className="dashboard-eyebrow">Rule-based indicator</p>
            <h3 id="security-score-title">Site security score</h3>
          </div>
          <strong className="security-score-count">
            {score === null ? 'No checks scored' : `${passedCount} of ${totalCount} checks passed`}
          </strong>
        </div>
        <p className="security-score-disclaimer">
          {score === null
            ? 'This scan did not return verifiable TLS or HTTP security signals. Run an applicable web scan to assess supported controls.'
            : 'Score = passed checks / assessed checks; each check has equal weight. Header checks measure presence, not policy quality. Compare only scans assessing similar controls; this is not a vulnerability assessment or a guarantee of security.'}
        </p>
        {checks.length > 0 && (
          <ul className="security-score-checks">
            {checks.map((check) => (
              <li className={check.passed ? 'is-passed' : 'is-failed'} key={check.label}>
                <span>{check.passed ? 'Pass' : 'Review'}</span>
                <div>
                  <strong>{check.label}</strong>
                  <small>{check.detail}</small>
                </div>
              </li>
            ))}
          </ul>
        )}
        {scanType === 'port_scan' && (
          <p className="security-score-disclaimer">
            Open ports are shown separately; an open port alone is not treated as a security finding.
          </p>
        )}
      </div>
    </section>
  )
}

function FullScanResults({ results }) {
  const modules = results.modules && typeof results.modules === 'object' ? results.modules : {}
  const entries = Object.entries(modules)
  const getState = (moduleResult) => {
    if (moduleResult?.skipped) return 'Skipped'
    if (moduleResult?.error) return 'Failed'
    return 'Completed'
  }
  const moduleStates = entries.map(([, moduleResult]) => getState(moduleResult))
  const countState = (state, summaryKey) =>
    toCount(
      results.summary?.[summaryKey],
      moduleStates.filter((item) => item === state).length,
    )
  const moduleRows = entries.map(([name, moduleResult]) => ({
    key: name,
    cells: [
      FULL_SCAN_MODULE_LABELS[name] || name,
      getState(moduleResult),
      formatValue(moduleResult?.reason || moduleResult?.error),
    ],
  }))

  return (
    <>
      <ScanError message={results.error} />
      <MetricGrid
        items={[
          { label: 'Completed', value: countState('Completed', 'completed'), tone: 'green' },
          { label: 'Failed', value: countState('Failed', 'failed'), tone: 'red' },
          { label: 'Skipped', value: countState('Skipped', 'skipped'), tone: 'yellow' },
          { label: 'Duration', value: formatDuration(results.total_duration_ms) },
        ]}
      />
      <BarChart
        title="Module outcomes"
        items={[
          { label: 'Completed', value: countState('Completed', 'completed'), tone: 'green' },
          { label: 'Failed', value: countState('Failed', 'failed'), tone: 'red' },
          { label: 'Skipped', value: countState('Skipped', 'skipped'), tone: 'yellow' },
        ]}
      />
      <ResultTable
        title="Diagnostic modules"
        columns={['Module', 'Status', 'Details']}
        rows={moduleRows}
        emptyMessage="No diagnostic modules were included in this scan."
      />
    </>
  )
}

export default function ScanResultVisualization({ scanType, results }) {
  if (!results || typeof results !== 'object' || Array.isArray(results)) {
    return (
      <>
        <SecurityScore scanType={scanType} results={{}} />
        <p className="scan-result-empty">No structured JSON results were recorded for this scan.</p>
      </>
    )
  }

  let visualization
  switch (scanType) {
    case 'port_scan':
      visualization = <PortScanResults results={results} />
      break
    case 'host_check':
      visualization = <HostCheckResults results={results} />
      break
    case 'dns_lookup':
      visualization = <DnsResults results={results} />
      break
    case 'http_check':
      visualization = <HttpResults results={results} />
      break
    case 'tls_check':
      visualization = <TlsResults results={results} />
      break
    case 'host_discovery':
      visualization = <HostDiscoveryResults results={results} />
      break
    case 'full_scan':
      visualization = <FullScanResults results={results} />
      break
    default:
      visualization = (
        <p className="scan-result-empty">
          No visual summary is available for this scan type. The structured JSON remains available below.
        </p>
      )
  }

  return (
    <>
      <SecurityScore scanType={scanType} results={results} />
      {visualization}
    </>
  )
}
