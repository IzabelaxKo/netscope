import { useState } from 'react'
import { Search, Activity, FileText, Play } from 'lucide-react'
import { getScanType, getScanTypeLabel } from '../../utils/scanReport.js'
import ResponsiveTableRegion from './ResponsiveTableRegion.jsx'

export default function ScanRunsTable({
  scanRuns = [],
  assets = [],
  isAdmin = true,
  onViewDetails,
  onNewScan,
}) {
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [selectedScanIds, setSelectedScanIds] = useState([])

  const getAssetName = (assetId) => {
    const asset = assets.find((a) => a.id === assetId)
    return asset ? `${asset.name} (#${assetId})` : `Asset #${assetId}`
  }

  const filteredScans = scanRuns.filter((scan) => {
    const matchesSearch =
      scan.status.toLowerCase().includes(search.toLowerCase()) ||
      getScanTypeLabel(scan).toLowerCase().includes(search.toLowerCase()) ||
      String(scan.results_json?.scan_name || '').toLowerCase().includes(search.toLowerCase()) ||
      String(scan.results_json?.raw_target || scan.results_json?.target || '').toLowerCase().includes(search.toLowerCase()) ||
      String(scan.id).includes(search) ||
      String(scan.asset_id).includes(search) ||
      String(scan.user_id).includes(search)
    const matchesStatus = !statusFilter || scan.status.toLowerCase() === statusFilter
    const matchesType = !typeFilter || getScanType(scan) === typeFilter
    return matchesSearch && matchesStatus && matchesType
  })
  const selectedScans = selectedScanIds
    .map((id) => scanRuns.find((scan) => scan.id === id))
    .filter(Boolean)

  const getScanTypeBadge = (scan) => {
    switch (getScanType(scan)) {
      case 'port_scan':
        return 'badge-blue'
      case 'host_check':
        return 'badge-green'
      case 'dns_lookup':
        return 'badge-yellow'
      case 'http_check':
        return 'badge-blue'
      case 'tls_check':
        return 'badge-green'
      case 'host_discovery':
        return 'badge-yellow'
      case 'full_scan':
        return 'badge-blue'
      default:
        return 'badge-gray'
    }
  }

  const getStatusBadge = (status) => {
    switch (status) {
      case 'completed':
        return 'badge-green'
      case 'failed':
        return 'badge-red'
      case 'running':
      case 'in_progress':
        return 'badge-blue'
      default:
        return 'badge-yellow'
    }
  }

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 18px', borderBottom: '1px solid var(--border)', flexWrap: 'wrap', gap: '10px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Search size={16} style={{ color: 'var(--text-muted)' }} />
          <input
            className="dashboard-search-input"
            type="text"
            placeholder="Search scans..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter scan status"
          >
            <option value="">All statuses</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="running">Running</option>
            <option value="pending">Pending</option>
          </select>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="Filter scan type"
          >
            <option value="">All types</option>
            <option value="full_scan">Full Scan</option>
            <option value="port_scan">Port Scan</option>
            <option value="host_check">Host Check</option>
            <option value="dns_lookup">DNS Lookup</option>
            <option value="http_check">HTTP Check</option>
            <option value="tls_check">TLS Check</option>
            <option value="host_discovery">Host Discovery</option>
          </select>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: '6px', color: 'var(--text-muted)', fontSize: '0.8rem' }}>
            <Activity size={14} /> Total Scans: {scanRuns.length}
          </span>
          {onNewScan && (
            <button className="action-btn action-btn-primary" type="button" onClick={onNewScan}>
              <Play size={13} /> Run Scan
            </button>
          )}
        </div>
      </div>

      {selectedScans.length > 0 && (
        <div style={{ padding: '10px 18px', borderBottom: '1px solid var(--border)' }}>
          <strong>Comparison ({selectedScans.length}/2)</strong>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '8px', marginTop: '8px' }}>
            {selectedScans.slice(0, 2).map((scan) => (
              <div
                key={scan.id}
                style={{ border: '1px solid var(--border)', borderRadius: '8px', padding: '8px' }}
              >
                <strong>Run #{scan.id} · {getScanTypeLabel(scan)}</strong>
                <div className="table-cell-mono" style={{ color: 'var(--text-muted)', fontSize: '0.78rem', marginTop: '4px' }}>
                  Status: {scan.status} · Asset #{scan.asset_id}
                </div>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.78rem', marginTop: '4px' }}>
                  Target: {scan.results_json?.raw_target || scan.results_json?.target || '—'}
                </div>
              </div>
            ))}
          </div>
          {selectedScans.length === 2 && (
            <button
              className="action-btn action-btn-outline"
              type="button"
              style={{ marginTop: '8px' }}
              onClick={() => setSelectedScanIds([])}
            >
              Clear comparison
            </button>
          )}
        </div>
      )}

      <ResponsiveTableRegion label="Scan activity table" tableClassName="dashboard-table-scans">
        <thead>
          <tr>
            <th style={{ width: '36px' }}>Compare</th>
            <th style={{ width: '60px' }}>ID</th>
            <th>Target Asset</th>
            <th>Scan Type</th>
            {isAdmin && <th>Initiated By</th>}
            <th>Status</th>
            <th>Started</th>
            <th>Completed</th>
            <th style={{ textAlign: 'right', width: '120px' }}>Results</th>
          </tr>
        </thead>
        <tbody>
          {filteredScans.length === 0 ? (
            <tr>
              <td colSpan={isAdmin ? 9 : 8} className="dashboard-empty-state">
                {scanRuns.length === 0
                  ? !isAdmin
                    ? 'No scan runs initiated yet. Select an asset to run a security scan.'
                    : 'No scan activity recorded yet.'
                  : 'No scans matching search.'}
              </td>
            </tr>
          ) : (
            filteredScans.map((scan) => (
              <tr key={scan.id}>
                <td>
                  <input
                    type="checkbox"
                    aria-label={`Compare scan run ${scan.id}`}
                    checked={selectedScanIds.includes(scan.id)}
                    onChange={(e) => {
                      setSelectedScanIds((current) => {
                        if (e.target.checked) {
                          if (current.includes(scan.id)) return current
                          return [...current, scan.id].slice(-2)
                        }
                        return current.filter((id) => id !== scan.id)
                      })
                    }}
                  />
                </td>
                <td className="table-cell-mono">#{scan.id}</td>
                <td style={{ fontWeight: 500 }}>{getAssetName(scan.asset_id)}</td>
                <td>
                  <span
                    className={`badge ${getScanTypeBadge(scan)}`}
                    title={scan.results_json?.scan_name || undefined}
                  >
                    {getScanTypeLabel(scan)}
                  </span>
                </td>
                {isAdmin && <td className="table-cell-mono">User #{scan.user_id}</td>}
                <td>
                  <span className={`badge ${getStatusBadge(scan.status)}`}>
                    {scan.status}
                  </span>
                </td>
                <td style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
                  {scan.created_at || 'N/A'}
                </td>
                <td style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
                  {scan.completed_at || 'Pending'}
                </td>
                <td>
                  <div className="table-cell-actions" style={{ justifyContent: 'flex-end' }}>
                    <button
                      className="action-btn action-btn-outline"
                      type="button"
                      onClick={() => onViewDetails(scan)}
                      title="View plain-text scan report"
                    >
                      <FileText size={13} /> View
                    </button>
                  </div>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </ResponsiveTableRegion>
    </div>
  )
}
