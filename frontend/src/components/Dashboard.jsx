import { useState, useEffect, useCallback } from 'react'
import Cookies from 'js-cookie'
import {
  RefreshCw,
  Server,
  Activity,
  FileCheck,
  AlertCircle,
  CheckCircle2,
  ArrowRight,
  ShieldCheck,
  Lock,
  Play,
} from 'lucide-react'
import UsersTable from './admin/UsersTable.jsx'
import AssetsTable from './admin/AssetsTable.jsx'
import AuthRequestsTable from './admin/AuthRequestsTable.jsx'
import ScanRunsTable from './admin/ScanRunsTable.jsx'
import {
  UserModal,
  AssetModal,
  ConfirmDialog,
  ScanDetailsModal,
  RequestAuthModal,
} from './admin/Modals.jsx'
import AssetDiagnosticsModal from './admin/AssetDiagnosticsModal.jsx'
import { RESTRICTED_ASSET_TYPES, SCAN_CATALOG } from '../constants/scans.js'
import { getScanTypeLabel } from '../utils/scanReport.js'

const API_BASE = 'http://127.0.0.1:5000'

const adminNavigation = [
  { label: 'Overview', target: 'overview' },
  { label: 'Assets', target: 'assets' },
  { label: 'Scans', target: 'scans' },
  { label: 'Accounts', target: 'accounts' },
  { label: 'Requests', target: 'requests' },
  { label: 'Activity', target: 'activity' },
]

const userNavigation = [
  { label: 'Overview', target: 'overview' },
  { label: 'My assets', target: 'assets' },
  { label: 'Scans', target: 'scans' },
  { label: 'Authorizations', target: 'requests' },
  { label: 'Traffic activity', target: 'activity' },
]

export function DashboardPanel({ id, title, description, action, children, className = '' }) {
  return (
    <section className={`dashboard-panel ${className}`} id={id} aria-labelledby={`${id}-heading`}>
      <div className="dashboard-panel-heading">
        <div>
          <h2 id={`${id}-heading`}>{title}</h2>
          {description && <p>{description}</p>}
        </div>
        {action && <div className="dashboard-panel-header-actions">{action}</div>}
      </div>
      {children || <p className="dashboard-empty-state">Data will appear here when available.</p>}
    </section>
  )
}

function getScanStatusMeta(status) {
  const label = (status || 'pending').toLowerCase()
  if (label === 'completed') return { label, tone: 'success', className: 'badge-green' }
  if (label === 'failed') return { label, tone: 'error', className: 'badge-red' }
  if (['pending', 'running', 'in_progress'].includes(label)) {
    return { label: label.replace('_', ' '), tone: 'warning', className: 'badge-yellow' }
  }
  return { label, tone: 'neutral', className: 'badge-blue' }
}

function formatOverviewTimestamp(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString()
}

function getScanResults(scan) {
  const results = scan?.results_json
  if (results && typeof results === 'object' && !Array.isArray(results)) return results
  if (typeof results === 'string') {
    try {
      const parsed = JSON.parse(results)
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
    } catch {
      return {}
    }
  }
  return {}
}

function getScanDuration(scan) {
  const results = getScanResults(scan)
  const duration = Number(results.total_duration_ms ?? results.response_time_ms)
  return Number.isFinite(duration) && duration >= 0 ? duration : null
}

function getScanActivityDays(scanRuns) {
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(today)
    date.setDate(today.getDate() - (6 - index))
    return {
      key: date.toDateString(),
      label: date.toLocaleDateString(undefined, { weekday: 'short' }),
      dateLabel: date.toLocaleDateString(),
      completed: 0,
      failed: 0,
      other: 0,
    }
  })
  const dayByKey = new Map(days.map((day) => [day.key, day]))

  scanRuns.forEach((scan) => {
    const createdAt = new Date(scan.created_at)
    if (Number.isNaN(createdAt.getTime())) return
    const day = dayByKey.get(createdAt.toDateString())
    if (!day) return

    const status = String(scan.status || '').toLowerCase()
    if (status === 'completed') day.completed += 1
    else if (status === 'failed') day.failed += 1
    else day.other += 1
  })

  return days
}

function BigScanOverview({
  asset,
  activeScan,
  latestScan,
  scanRuns,
  assets,
  onRunScan,
  onViewActivity,
  canRunScan,
  onRequestAuthorization,
}) {
  const activityDays = getScanActivityDays(scanRuns)
  const maxDailyScans = Math.max(
    1,
    ...activityDays.map((day) => day.completed + day.failed + day.other)
  )
  const recentScans = [...scanRuns]
    .sort((first, second) => Number(second.id) - Number(first.id))
    .slice(0, 4)
  const latestDuration = latestScan ? getScanDuration(latestScan) : null
  const recentRunCount = activityDays.reduce(
    (total, day) => total + day.completed + day.failed + day.other,
    0
  )
  const targetStatus = activeScan
    ? { label: 'Running', tone: 'running' }
    : latestScan
      ? {
          label: latestScan.status || 'Unknown',
          tone: getScanStatusMeta(latestScan.status).tone,
        }
      : { label: 'No scan data', tone: 'neutral' }

  return (
    <section className="dashboard-panel dashboard-big-scan" aria-labelledby="big-scan-title">
      <div className="big-scan-header">
        <div className="big-scan-heading">
          <div className="big-scan-heading-title">
            <p className="dashboard-eyebrow">Scan operations</p>
            <h2 id="big-scan-title">Big Scan</h2>
          </div>
          <span className={`big-scan-status is-${targetStatus.tone}`} role="status">
            <span className="big-scan-status-dot" />
            {targetStatus.label}
          </span>
        </div>
        <div className="big-scan-target">
          <span>Target</span>
          <strong>{asset?.name || 'No scan target selected'}</strong>
          {asset?.target && <code>{asset.target}</code>}
        </div>
        <div className="big-scan-header-action">
          {asset && (canRunScan ? (
            <button
              className="action-btn action-btn-primary"
              type="button"
              onClick={() => onRunScan(asset, 'full_scan')}
              disabled={Boolean(activeScan)}
            >
              <Play size={13} />
              {activeScan ? 'Scan in progress' : 'Run full scan'}
            </button>
          ) : (
            <button
              className="dashboard-guidance-action"
              type="button"
              onClick={onRequestAuthorization}
            >
              Request authorization <ArrowRight size={13} />
            </button>
          ))}
        </div>
      </div>

      <div className="big-scan-metrics" aria-label="Scan metrics">
        <article className="big-scan-metric">
          <span>Runs · 7 days</span>
          <strong>{recentRunCount}</strong>
        </article>
        <article className="big-scan-metric">
          <span>Completed</span>
          <strong>{scanRuns.filter((scan) => scan.status === 'completed').length}</strong>
        </article>
        <article className="big-scan-metric">
          <span>Failed</span>
          <strong>{scanRuns.filter((scan) => scan.status === 'failed').length}</strong>
        </article>
        <article className="big-scan-metric">
          <span>Latest duration</span>
          <strong>{latestDuration === null ? '—' : `${Math.round(latestDuration)} ms`}</strong>
        </article>
      </div>

      <div className="big-scan-details">
        <section className="big-scan-chart-panel" aria-labelledby="big-scan-chart-title">
          <div className="big-scan-section-heading">
            <div>
              <h3 id="big-scan-chart-title">Scan activity</h3>
              <p>Saved scan runs · last 7 days</p>
            </div>
            <div className="big-scan-legend" aria-hidden="true">
              <span><i className="is-completed" />Completed</span>
              <span><i className="is-failed" />Failed</span>
            </div>
          </div>
          <div
            className="big-scan-chart"
            role="img"
            aria-label={`Scan activity for the last 7 days: ${recentRunCount} saved runs`}
          >
            {activityDays.map((day) => {
              const total = day.completed + day.failed + day.other
              const scale = 76 / maxDailyScans
              return (
                <div
                  className="big-scan-chart-day"
                  key={day.key}
                  title={`${day.dateLabel}: ${total} scan${total === 1 ? '' : 's'}`}
                >
                  <div className="big-scan-chart-track">
                    {total ? (
                      <div className="big-scan-bar">
                        {day.other > 0 && (
                          <span className="is-other" style={{ height: `${day.other * scale}px` }} />
                        )}
                        {day.failed > 0 && (
                          <span className="is-failed" style={{ height: `${day.failed * scale}px` }} />
                        )}
                        {day.completed > 0 && (
                          <span className="is-completed" style={{ height: `${day.completed * scale}px` }} />
                        )}
                      </div>
                    ) : (
                      <span className="big-scan-chart-zero" />
                    )}
                  </div>
                  <span className="big-scan-chart-label">{day.label}</span>
                </div>
              )
            })}
          </div>
          {recentRunCount === 0 && (
            <p className="big-scan-empty-note">No scan activity recorded in the last 7 days.</p>
          )}
        </section>

        <section className="big-scan-events" aria-labelledby="big-scan-events-title">
          <div className="big-scan-section-heading">
            <div>
              <h3 id="big-scan-events-title">Recent scan events</h3>
              <p>Latest saved results</p>
            </div>
            <button className="dashboard-scan-link" type="button" onClick={onViewActivity}>
              View all <ArrowRight size={13} />
            </button>
          </div>
          {recentScans.length ? (
            <div className="big-scan-event-list">
              {recentScans.map((scan) => {
                const eventAsset = assets.find((item) => item.id === scan.asset_id)
                const status = getScanStatusMeta(scan.status)
                return (
                  <article className="big-scan-event" key={scan.id}>
                    <span className={`big-scan-event-mark is-${status.tone}`} />
                    <div className="big-scan-event-copy">
                      <strong>{eventAsset?.name || `Asset #${scan.asset_id}`}</strong>
                      <span>{getScanTypeLabel(scan)} · #{scan.id}</span>
                    </div>
                    <div className="big-scan-event-meta">
                      <span className={`badge ${status.className}`}>{status.label}</span>
                      <time>{formatOverviewTimestamp(scan.created_at)}</time>
                    </div>
                  </article>
                )
              })}
            </div>
          ) : (
            <p className="big-scan-empty-note">Run a scan to see recent events here.</p>
          )}
        </section>
      </div>
    </section>
  )
}

function DashboardOverview({
  isAdmin,
  assets,
  authRequests,
  scanRuns,
  assetDiagnostics,
  activeScan,
  onAddAsset,
  onViewAssets,
  onViewScans,
  onViewRequests,
  onViewActivity,
  onRunScan,
}) {
  const restrictedAssets = assets.filter((asset) =>
    RESTRICTED_ASSET_TYPES.includes(asset.asset_type)
  )
  const pendingRequests = authRequests.filter((request) => request.status === 'pending')
  const acceptedRequests = authRequests.filter((request) => request.status === 'accepted')
  const rejectedRequests = authRequests.filter((request) => request.status === 'rejected')
  const completedScans = scanRuns.filter((scan) => scan.status === 'completed')
  const failedScans = scanRuns.filter((scan) => scan.status === 'failed')

  const sortedScans = [...scanRuns].sort(
    (first, second) => Number(second.id) - Number(first.id)
  )
  const latestScanByAsset = new Map()
  sortedScans.forEach((scan) => {
    if (!latestScanByAsset.has(scan.asset_id)) {
      latestScanByAsset.set(scan.asset_id, scan)
    }
  })

  const keyAsset =
    assets.find((asset) => latestScanByAsset.has(asset.id)) ||
    assets.find((asset) => {
      const diagnostics = assetDiagnostics[asset.id]
      return diagnostics && Object.keys(diagnostics).length > 0
    }) ||
    assets[0] ||
    null

  const keyAssetScan = keyAsset ? latestScanByAsset.get(keyAsset.id) || null : null
  const keyAssetAuth = keyAsset
    ? authRequests.find(
        (request) => request.asset_id === keyAsset.id && request.status === 'accepted'
      ) ||
      authRequests.find(
        (request) => request.asset_id === keyAsset.id && request.status === 'pending'
      ) ||
      authRequests.find((request) => request.asset_id === keyAsset.id) ||
      null
    : null
  const keyAssetDiagnostics = keyAsset ? assetDiagnostics[keyAsset.id] : null
  const keyDiag = keyAssetDiagnostics || {}
  const keyAssetRestricted = Boolean(
    keyAsset && RESTRICTED_ASSET_TYPES.includes(keyAsset.asset_type)
  )
  const keyAssetAuthorized = !keyAssetRestricted || keyAssetAuth?.status === 'accepted'
  const keyAssetNeedsAuth = Boolean(keyAsset && keyAssetRestricted && !keyAssetAuthorized)
  const keyScanMeta = keyAssetScan ? getScanStatusMeta(keyAssetScan.status) : null
  const scanTarget = activeScan?.asset || keyAsset
  const scanTargetLatest = scanTarget ? latestScanByAsset.get(scanTarget.id) || null : null
  const scanTargetRestricted = Boolean(
    scanTarget && RESTRICTED_ASSET_TYPES.includes(scanTarget.asset_type)
  )
  const scanTargetAuthorized = !scanTargetRestricted || authRequests.some(
    (request) => request.asset_id === scanTarget.id && request.status === 'accepted'
  )

  const privateAssetsNeedingAuthorization = restrictedAssets.filter((asset) => {
    return !authRequests.some(
      (request) =>
        request.asset_id === asset.id && ['accepted', 'pending'].includes(request.status)
    )
  })

  let nextStep
  if (!assets.length) {
    nextStep = {
      title: 'Add your first asset',
      message: 'Register a device, server, or web page to start tracking diagnostics and scan history.',
      action: 'Add an asset',
      onClick: onAddAsset,
    }
  } else if (keyAssetNeedsAuth) {
    nextStep = keyAssetAuth?.status === 'pending'
      ? {
          title: 'Authorization pending',
          message: `${keyAsset.name} is waiting for administrator review before private diagnostics can run.`,
          action: 'View authorizations',
          onClick: onViewRequests,
        }
      : {
          title: 'Verify a private asset',
          message: `${keyAsset.name} needs administrator approval before private diagnostics can run.`,
          action: isAdmin ? 'Review authorizations' : 'Open authorizations',
          onClick: onViewRequests,
        }
  } else if (pendingRequests.length > 0) {
    nextStep = {
      title: isAdmin ? 'Authorizations need review' : 'Authorizations in progress',
      message: isAdmin
        ? `${pendingRequests.length} authorization ${pendingRequests.length === 1 ? 'request is' : 'requests are'} waiting for a decision.`
        : `${pendingRequests.length} authorization ${pendingRequests.length === 1 ? 'request is' : 'requests are'} waiting for review.`,
      action: isAdmin ? 'Review requests' : 'View requests',
      onClick: onViewRequests,
    }
  } else if (privateAssetsNeedingAuthorization.length > 0) {
    nextStep = {
      title: 'Unlock private diagnostics',
      message: `${privateAssetsNeedingAuthorization.length} private ${privateAssetsNeedingAuthorization.length === 1 ? 'asset needs' : 'assets need'} administrator approval before scanning.`,
      action: 'View assets',
      onClick: onViewAssets,
    }
  } else if (failedScans.length > 0) {
    nextStep = {
      title: 'Review failed scans',
      message: `${failedScans.length} ${failedScans.length === 1 ? 'scan needs' : 'scans need'} attention before you continue.`,
      action: 'View activity',
      onClick: onViewActivity,
    }
  } else if (!scanRuns.length) {
    nextStep = {
      title: 'Run your first scan',
      message: 'Choose a diagnostic and a target to start building your scan history.',
      action: 'Browse scans',
      onClick: onViewScans,
    }
  } else {
    nextStep = {
      title: 'Keep diagnostics current',
      message: keyAsset
        ? `Run a full scan against ${keyAsset.name} to refresh host, port, DNS, HTTP, TLS, and discovery results.`
        : 'Run a scan to refresh diagnostics for your assets.',
      action: 'Run full scan',
      onClick: () => (keyAsset ? onRunScan(keyAsset, 'full_scan') : onViewScans()),
    }
  }

  const keyAuthBadge = !keyAsset
    ? null
    : !keyAssetRestricted
      ? { label: 'Public target', className: 'badge-blue' }
      : keyAssetAuth?.status === 'accepted'
        ? { label: 'Authorized', className: 'badge-green' }
        : keyAssetAuth?.status === 'pending'
          ? { label: 'Authorization pending', className: 'badge-yellow' }
          : keyAssetAuth?.status === 'rejected'
            ? { label: 'Authorization rejected', className: 'badge-red' }
            : { label: 'Authorization required', className: 'badge-yellow' }

  return (
    <section className="dashboard-overview" aria-label="Dashboard overview">
      <div className="dashboard-stat-grid dashboard-overview-stats">
        <article className="dashboard-stat-card">
          <div className="dashboard-stat-heading">
            <h2>Assets</h2>
            <span className="dashboard-stat-icon dashboard-stat-icon-info" aria-hidden="true">
              <Server size={17} />
            </span>
          </div>
          <p className="dashboard-stat-value">{assets.length}</p>
          <p className="dashboard-stat-note">
            {restrictedAssets.length} private · {assets.length - restrictedAssets.length} open
          </p>
        </article>

        <article className="dashboard-stat-card">
          <div className="dashboard-stat-heading">
            <h2>Pending auth</h2>
            <span
              className={`dashboard-stat-icon ${
                pendingRequests.length
                  ? 'dashboard-stat-icon-warning'
                  : 'dashboard-stat-icon-success'
              }`}
              aria-hidden="true"
            >
              <FileCheck size={17} />
            </span>
          </div>
          <p className="dashboard-stat-value">{pendingRequests.length}</p>
          <p className="dashboard-stat-note">
            {acceptedRequests.length} approved · {rejectedRequests.length} rejected
          </p>
        </article>

        <article className="dashboard-stat-card">
          <div className="dashboard-stat-heading">
            <h2>Completed scans</h2>
            <span className="dashboard-stat-icon dashboard-stat-icon-success" aria-hidden="true">
              <Activity size={17} />
            </span>
          </div>
          <p className="dashboard-stat-value">{completedScans.length}</p>
          <p className="dashboard-stat-note">{scanRuns.length} total runs</p>
        </article>

        <article className="dashboard-stat-card">
          <div className="dashboard-stat-heading">
            <h2>Failed scans</h2>
            <span
              className={`dashboard-stat-icon ${
                failedScans.length
                  ? 'dashboard-stat-icon-warning'
                  : 'dashboard-stat-icon-success'
              }`}
              aria-hidden="true"
            >
              <AlertCircle size={17} />
            </span>
          </div>
          <p className="dashboard-stat-value">{failedScans.length}</p>
          <p className="dashboard-stat-note">
            {failedScans.length ? 'Needs attention' : 'No failures'}
          </p>
        </article>
      </div>

      <BigScanOverview
        asset={scanTarget}
        activeScan={activeScan}
        latestScan={scanTargetLatest}
        scanRuns={scanRuns}
        assets={assets}
        onRunScan={onRunScan}
        onViewActivity={onViewActivity}
        canRunScan={scanTargetAuthorized}
        onRequestAuthorization={onViewRequests}
      />

      <div className="dashboard-overview-grid">
        <section className="dashboard-panel dashboard-overview-card">
          <div className="dashboard-panel-heading">
            <div>
              <p className="dashboard-eyebrow">Key asset</p>
              <h2>{keyAsset ? keyAsset.name : 'No assets yet'}</h2>
            </div>
            <button className="dashboard-scan-link" type="button" onClick={onViewAssets}>
              All assets <ArrowRight size={13} />
            </button>
          </div>

          <div className="dashboard-overview-body">
            {keyAsset ? (
              <>
                <div className="dashboard-overview-asset-head">
                  <p className="dashboard-overview-target table-cell-mono">{keyAsset.target}</p>
                  <span
                    className={`badge ${keyAssetRestricted ? 'badge-yellow' : 'badge-blue'}`}
                  >
                    {keyAsset.asset_type}
                  </span>
                </div>

                <div className="asset-diag-inline">
                  {keyDiag.hostCheck && (
                    <span
                      className={`asset-diag-pill ${
                        keyDiag.hostCheck.online ? 'is-online' : 'is-offline'
                      }`}
                    >
                      <span
                        className={`diag-beacon-dot ${
                          keyDiag.hostCheck.online
                            ? 'diag-beacon-online'
                            : 'diag-beacon-offline'
                        }`}
                      />
                      {keyDiag.hostCheck.online ? 'Online' : 'Offline'} ·{' '}
                      {keyDiag.hostCheck.response_time_ms}ms
                    </span>
                  )}
                  {keyDiag.portScan && (
                    <span className="asset-diag-pill is-ports">
                      {keyDiag.portScan.summary?.open ?? 0}/
                      {keyDiag.portScan.summary?.total ?? 0} open
                    </span>
                  )}
                  {keyDiag.hostDiscovery && (
                    <span className="asset-diag-pill is-hosts">
                      {keyDiag.hostDiscovery.summary?.discovered ?? 0} hosts
                    </span>
                  )}
                  {!keyDiag.hostCheck && !keyDiag.portScan && !keyDiag.hostDiscovery && (
                    <span className="badge badge-gray">No diagnostics yet</span>
                  )}
                </div>

                <div className="dashboard-overview-status-row">
                  {keyAuthBadge && (
                    <span className={`badge ${keyAuthBadge.className}`}>{keyAuthBadge.label}</span>
                  )}
                  {keyScanMeta && (
                    <span className={`badge ${keyScanMeta.className}`}>
                      Last scan {keyScanMeta.label}
                    </span>
                  )}
                  {keyAssetScan?.created_at && (
                    <span>{formatOverviewTimestamp(keyAssetScan.created_at)}</span>
                  )}
                </div>

                <div className="dashboard-overview-actions">
                  {keyAssetAuthorized ? (
                    <button
                      className="action-btn action-btn-primary"
                      type="button"
                      onClick={() => onRunScan(keyAsset, 'full_scan')}
                    >
                      <Play size={13} /> Run full scan
                    </button>
                  ) : (
                    <button
                      className="dashboard-guidance-action"
                      type="button"
                      onClick={onViewRequests}
                    >
                      {keyAssetAuth?.status === 'pending'
                        ? 'Check authorization'
                        : 'Request authorization'}{' '}
                      <ArrowRight size={13} />
                    </button>
                  )}
                  <button
                    className="action-btn action-btn-outline"
                    type="button"
                    onClick={onViewAssets}
                  >
                    Manage assets
                  </button>
                </div>
              </>
            ) : (
              <div className="dashboard-overview-empty">
                <p>Add a device or website to see its diagnostics here.</p>
                <button className="action-btn action-btn-primary" type="button" onClick={onAddAsset}>
                  Add asset
                </button>
              </div>
            )}
          </div>
        </section>

        <section className="dashboard-panel dashboard-overview-card">
          <div className="dashboard-panel-heading">
            <div>
              <p className="dashboard-eyebrow">Next action</p>
              <h2>{nextStep.title}</h2>
            </div>
          </div>

          <div className="dashboard-overview-body">
            <p className="dashboard-overview-message">{nextStep.message}</p>
            <button className="dashboard-guidance-action" type="button" onClick={nextStep.onClick}>
              {nextStep.action} <ArrowRight size={14} />
            </button>

            <div className="dashboard-overview-mini-grid">
              <div className="dashboard-overview-mini">
                <span>Authorizations</span>
                <strong>{pendingRequests.length} pending</strong>
                <p>
                  {acceptedRequests.length} approved · {rejectedRequests.length} rejected
                </p>
                <button className="dashboard-scan-link" type="button" onClick={onViewRequests}>
                  Open authorizations <ArrowRight size={13} />
                </button>
              </div>
              <div className="dashboard-overview-mini">
                <span>Scans</span>
                <strong>{completedScans.length} completed</strong>
                <p>
                  {failedScans.length} failed · {scanRuns.length} total
                </p>
                <button className="dashboard-scan-link" type="button" onClick={onViewScans}>
                  Browse scans <ArrowRight size={13} />
                </button>
              </div>
            </div>
          </div>
        </section>
      </div>

    </section>
  )
}

// Catalog of scans shown in the overview. Scans marked with
// `requiresVerification` are locked until a private page is verified, so new
// diagnostics can be added to the shared catalog as they ship.
function ScanCard({ scan, assets, authRequests, onRun, onAddAsset }) {
  const [selectedAssetId, setSelectedAssetId] = useState('')
  const selectedAsset =
    assets.find((asset) => String(asset.id) === String(selectedAssetId)) || assets[0]

  const selectedRequest = selectedAsset
    ? authRequests.find((request) => request.asset_id === selectedAsset.id)
    : null
  const needsAuthorization =
    selectedAsset &&
    RESTRICTED_ASSET_TYPES.includes(selectedAsset.asset_type) &&
    selectedRequest?.status !== 'accepted'

  const Icon = scan.icon

  return (
    <article className="dashboard-scan-card">
      <div className="dashboard-scan-card-top">
        <span className={`dashboard-scan-icon dashboard-stat-icon-${scan.tone}`} aria-hidden="true">
          <Icon size={18} />
        </span>
        <span className="badge badge-green">Available</span>
      </div>
      <h3>{scan.name}</h3>
      <p>{scan.description}</p>

      {assets.length ? (
        <div className="dashboard-scan-actions">
          <select
            className="dashboard-scan-select"
            aria-label={`Asset to use with ${scan.name}`}
            value={selectedAsset ? String(selectedAsset.id) : ''}
            onChange={(event) => setSelectedAssetId(event.target.value)}
          >
            {assets.map((asset) => (
              <option key={asset.id} value={asset.id}>
                {asset.name} · {asset.target}
              </option>
            ))}
          </select>
          <button
            className="action-btn action-btn-primary dashboard-scan-run-btn"
            type="button"
            onClick={() => onRun(selectedAsset, scan.mode)}
          >
            {scan.actionLabel} <ArrowRight size={14} />
          </button>
          {needsAuthorization && (
            <p className="dashboard-scan-hint">
              <Lock size={12} /> Private page — administrator approval required before running.
            </p>
          )}
        </div>
      ) : (
        <button className="dashboard-scan-link" type="button" onClick={onAddAsset}>
          Add an asset to run this scan <ArrowRight size={14} />
        </button>
      )}
    </article>
  )
}

function ScansPossibleSection({
  assets,
  authRequests,
  onRunScan,
  onAddAsset,
  onViewAuthorizations,
}) {
  const availableScans = SCAN_CATALOG.filter((scan) => !scan.requiresVerification)
  const lockedScans = SCAN_CATALOG.filter((scan) => scan.requiresVerification)
  const hasRestrictedAssets = assets.some((asset) =>
    RESTRICTED_ASSET_TYPES.includes(asset.asset_type)
  )
  const verifiedAssets = assets.filter((asset) =>
    authRequests.some(
      (request) => request.asset_id === asset.id && request.status === 'accepted'
    )
  ).length

  return (
    <section className="dashboard-scan-section" aria-labelledby="dashboard-scans-title">
      <div className="dashboard-scan-section-heading">
        <div>
          <p className="dashboard-eyebrow">Diagnostics</p>
          <h2 id="dashboard-scans-title">Scans possible for you</h2>
          <p>
            Diagnostics you can run right now. Verified pages unlock additional scans as
            they are added.
          </p>
        </div>
        <span className="badge badge-blue">
          {availableScans.length} available
        </span>
      </div>

      <div className="dashboard-scan-grid">
        {availableScans.map((scan) => (
          <ScanCard
            key={scan.id}
            scan={scan}
            assets={assets}
            authRequests={authRequests}
            onRun={onRunScan}
            onAddAsset={onAddAsset}
          />
        ))}

        {lockedScans.length ? (
          lockedScans.map((scan) => {
            const Icon = scan.icon
            return (
              <article className="dashboard-scan-card is-locked" key={scan.id}>
                <div className="dashboard-scan-card-top">
                  <span className="dashboard-scan-icon dashboard-scan-icon-locked" aria-hidden="true">
                    <Icon size={18} />
                  </span>
                  <span className="badge badge-gray">Verification required</span>
                </div>
                <h3>{scan.name}</h3>
                <p>{scan.description}</p>
                <button className="dashboard-scan-link" type="button" onClick={onViewAuthorizations}>
                  Verify a page to unlock <ArrowRight size={14} />
                </button>
              </article>
            )
          })
        ) : (
          <article className="dashboard-scan-card is-locked">
            <div className="dashboard-scan-card-top">
              <span className="dashboard-scan-icon dashboard-scan-icon-locked" aria-hidden="true">
                <ShieldCheck size={18} />
              </span>
              <span className="badge badge-gray">Verification required</span>
            </div>
            <h3>More scans unlock with verification</h3>
            <p>
              {verifiedAssets
                ? 'Your verified pages will unlock new diagnostics as they become available.'
                : hasRestrictedAssets
                  ? 'Get administrator approval for a private page to unlock additional diagnostics as they ship.'
                  : 'Add a private page and request administrator approval to unlock additional diagnostics as they ship.'}
            </p>
            {hasRestrictedAssets || verifiedAssets ? (
              <button className="dashboard-scan-link" type="button" onClick={onViewAuthorizations}>
                Review authorizations <ArrowRight size={14} />
              </button>
            ) : (
              <button className="dashboard-scan-link" type="button" onClick={onAddAsset}>
                Add a private page <ArrowRight size={14} />
              </button>
            )}
          </article>
        )}
      </div>
    </section>
  )
}

export default function Dashboard({ isAdmin, currentUser }) {
  const navigation = isAdmin ? adminNavigation : userNavigation
  const [activeTab, setActiveTab] = useState('overview')

  // Logged-in user fallback state
  const [resolvedUser, setResolvedUser] = useState(null)
  const effectiveUser = currentUser || resolvedUser

  // Data State
  const [users, setUsers] = useState([])
  const [assets, setAssets] = useState([])
  const [authRequests, setAuthRequests] = useState([])
  const [scanRuns, setScanRuns] = useState([])
  const [isLoading, setIsLoading] = useState(false)
  const [alert, setAlert] = useState(null)

  // Modals state
  const [userModal, setUserModal] = useState({ isOpen: false, isEdit: false, data: null })
  const [assetModal, setAssetModal] = useState({ isOpen: false, isEdit: false, data: null })
  const [requestAuthModal, setRequestAuthModal] = useState({ isOpen: false, preselectedAssetId: null })
  const [confirmDialog, setConfirmDialog] = useState({ isOpen: false, title: '', message: '', onConfirm: null })
  const [scanModal, setScanModal] = useState({ isOpen: false, scan: null })
  const [diagModal, setDiagModal] = useState({ isOpen: false, asset: null, mode: 'port_scan', openSeq: 0 })
  const [activeFullScan, setActiveFullScan] = useState(null)
  const [assetDiagnostics, setAssetDiagnostics] = useState({})

  const showAlert = (message, type = 'success') => {
    setAlert({ message, type })
    setTimeout(() => {
      setAlert(null)
    }, 5000)
  }

  const getAuthHeaders = () => {
    const token = Cookies.get('session_token')?.trim()
    return {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    }
  }

  // Ensure current user is resolved if not passed as prop
  useEffect(() => {
    if (currentUser) return

    const token = Cookies.get('session_token')?.trim()
    if (!token) return

    let isMounted = true
    fetch(`${API_BASE}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data?.user) {
          setResolvedUser(data.user)
        }
      })
      .catch((err) => console.error('Failed to resolve current user:', err))

    return () => {
      isMounted = false
    }
  }, [currentUser])

  // Data Fetching for manual refreshes
  const loadData = useCallback(async () => {
    const uid = effectiveUser?.id
    if (!isAdmin && !uid) return

    setIsLoading(true)
    try {
      const headers = getAuthHeaders()

      if (isAdmin) {
        const [usersRes, assetsRes, reqsRes, scansRes] = await Promise.all([
          fetch(`${API_BASE}/admin/users`, { headers }),
          fetch(`${API_BASE}/admin/assets`, { headers }),
          fetch(`${API_BASE}/admin/authorization_requests`, { headers }),
          fetch(`${API_BASE}/admin/scan_runs`, { headers }),
        ])

        if (usersRes.ok) setUsers(await usersRes.json())
        if (assetsRes.ok) setAssets(await assetsRes.json())
        if (reqsRes.ok) setAuthRequests(await reqsRes.json())
        if (scansRes.ok) setScanRuns(await scansRes.json())
      } else {
        // User Mode: fetch only user's assets, auth requests, and scan runs
        const [assetsRes, reqsRes, scansRes] = await Promise.all([
          fetch(`${API_BASE}/user/assets/${uid}`, { headers }),
          fetch(`${API_BASE}/user/authorization_requests/${uid}`, { headers }),
          fetch(`${API_BASE}/user/scan_runs/${uid}`, { headers }),
        ])

        if (assetsRes.ok) setAssets(await assetsRes.json())
        if (reqsRes.ok) setAuthRequests(await reqsRes.json())
        if (scansRes.ok) setScanRuns(await scansRes.json())
      }
    } catch (err) {
      console.error('Failed to load dashboard data:', err)
      showAlert('Unable to connect to backend API server.', 'error')
    } finally {
      setIsLoading(false)
    }
  }, [isAdmin, effectiveUser])

  // Initial load
  useEffect(() => {
    const uid = (currentUser || resolvedUser)?.id
    if (!isAdmin && !uid) return

    let isMounted = true

    const fetchInitialData = async () => {
      try {
        const token = Cookies.get('session_token')?.trim()
        const headers = {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        }

        if (isAdmin) {
          const [usersRes, assetsRes, reqsRes, scansRes] = await Promise.all([
            fetch(`${API_BASE}/admin/users`, { headers }),
            fetch(`${API_BASE}/admin/assets`, { headers }),
            fetch(`${API_BASE}/admin/authorization_requests`, { headers }),
            fetch(`${API_BASE}/admin/scan_runs`, { headers }),
          ])

          if (!isMounted) return
          if (usersRes.ok) setUsers(await usersRes.json())
          if (assetsRes.ok) setAssets(await assetsRes.json())
          if (reqsRes.ok) setAuthRequests(await reqsRes.json())
          if (scansRes.ok) setScanRuns(await scansRes.json())
        } else {
          const [assetsRes, reqsRes, scansRes] = await Promise.all([
            fetch(`${API_BASE}/user/assets/${uid}`, { headers }),
            fetch(`${API_BASE}/user/authorization_requests/${uid}`, { headers }),
            fetch(`${API_BASE}/user/scan_runs/${uid}`, { headers }),
          ])

          if (!isMounted) return
          if (assetsRes.ok) setAssets(await assetsRes.json())
          if (reqsRes.ok) setAuthRequests(await reqsRes.json())
          if (scansRes.ok) setScanRuns(await scansRes.json())
        }
      } catch (err) {
        console.error('Initial fetch failed:', err)
      }
    }

    fetchInitialData()

    return () => {
      isMounted = false
    }
  }, [isAdmin, currentUser, resolvedUser])

  // --- USER (ACCOUNT) ACTIONS (ADMIN ONLY) ---
  const handleSaveUser = async (formData) => {
    try {
      const headers = getAuthHeaders()
      if (userModal.isEdit && userModal.data) {
        const res = await fetch(`${API_BASE}/admin/user_edit/${userModal.data.id}`, {
          method: 'POST',
          headers,
          body: JSON.stringify(formData),
        })
        if (!res.ok) throw new Error('Failed to update user')
        showAlert(`User ${formData.email} updated successfully.`)
      } else {
        const res = await fetch(`${API_BASE}/users`, {
          method: 'POST',
          headers,
          body: JSON.stringify(formData),
        })
        if (!res.ok) throw new Error('Failed to create user')
        showAlert(`User ${formData.email} created successfully.`)
      }
      setUserModal({ isOpen: false, isEdit: false, data: null })
      loadData()
    } catch (err) {
      showAlert(err.message, 'error')
    }
  }

  const handleDeleteUser = (user) => {
    setConfirmDialog({
      isOpen: true,
      title: 'Delete Account',
      message: `Are you sure you want to permanently delete user "${user.email}" (ID #${user.id})? This cannot be undone.`,
      confirmText: 'Delete User',
      confirmVariant: 'danger',
      onConfirm: async () => {
        try {
          const res = await fetch(`${API_BASE}/admin/users/${user.id}`, {
            method: 'DELETE',
            headers: getAuthHeaders(),
          })
          if (!res.ok) throw new Error('Failed to delete user')
          showAlert(`User "${user.email}" was deleted.`)
          setConfirmDialog({ isOpen: false, title: '', message: '', onConfirm: null })
          loadData()
        } catch (err) {
          showAlert(err.message, 'error')
        }
      },
    })
  }

  // --- ASSET ACTIONS ---
  const handleSaveAsset = async (formData) => {
    try {
      const headers = getAuthHeaders()
      const payload = {
        ...formData,
        user_id: isAdmin ? formData.user_id || effectiveUser?.id : effectiveUser?.id,
      }

      if (assetModal.isEdit && assetModal.data) {
        const url = isAdmin
          ? `${API_BASE}/admin/asset_edit/${assetModal.data.id}`
          : `${API_BASE}/user/asset_edit/${assetModal.data.id}`

        const res = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
        })
        if (!res.ok) throw new Error('Failed to update asset')
        showAlert(`Asset "${formData.name}" updated successfully.`)
      } else {
        const url = isAdmin ? `${API_BASE}/assets` : `${API_BASE}/user/assets`
        const res = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
        })
        if (!res.ok) throw new Error('Failed to add asset')
        showAlert(
          formData.asset_type === 'private_page'
            ? `Asset "${formData.name}" created. Request administrator authorization before running private scans.`
            : `Asset "${formData.name}" registered successfully.`
        )
      }
      setAssetModal({ isOpen: false, isEdit: false, data: null })
      loadData()
    } catch (err) {
      showAlert(err.message, 'error')
    }
  }

  const handleDeleteAsset = (asset) => {
    setConfirmDialog({
      isOpen: true,
      title: 'Delete Asset',
      message: `Are you sure you want to delete asset "${asset.name}" (${asset.target})?`,
      confirmText: 'Delete Asset',
      confirmVariant: 'danger',
      onConfirm: async () => {
        try {
          const url = isAdmin
            ? `${API_BASE}/admin/assets/${asset.id}`
            : `${API_BASE}/user/assets/${asset.id}`

          const res = await fetch(url, {
            method: 'DELETE',
            headers: getAuthHeaders(),
          })
          if (!res.ok) throw new Error('Failed to delete asset')
          showAlert(`Asset "${asset.name}" was deleted.`)
          setConfirmDialog({ isOpen: false, title: '', message: '', onConfirm: null })
          loadData()
        } catch (err) {
          showAlert(err.message, 'error')
        }
      },
    })
  }

  // --- AUTHORIZATION REQUEST ACTIONS ---
  const handleUpdateAuthRequest = async (request, status) => {
    try {
      const res = await fetch(`${API_BASE}/admin/authorization_requests/${request.id}`, {
        method: 'POST',
        headers: getAuthHeaders(),
        body: JSON.stringify({ status }),
      })
      const responseData = await res.json()
      if (!res.ok) throw new Error(responseData.error || 'Failed to update request')
      showAlert(
        status === 'accepted'
          ? `Authorization request #${request.id} accepted.`
          : `Authorization request #${request.id} rejected and removed.`
      )
      loadData()
    } catch (err) {
      showAlert(err.message, 'error')
    }
  }

  // User: Submit new authorization request
  const handleCreateAuthRequest = async (authData) => {
    try {
      const res = await fetch(`${API_BASE}/user/authorization_requests`, {
        method: 'POST',
        headers: getAuthHeaders(),
        body: JSON.stringify(authData),
      })
      if (!res.ok) {
        const errorData = await res.json()
        throw new Error(errorData.error || 'Failed to submit authorization request')
      }
      showAlert('Authorization request submitted! An administrator will review your request.')
      setRequestAuthModal({ isOpen: false, preselectedAssetId: null })
      loadData()
    } catch (err) {
      showAlert(err.message, 'error')
    }
  }

  // User: Cancel authorization request
  const handleDeleteAuthRequest = (request) => {
    setConfirmDialog({
      isOpen: true,
      title: 'Cancel Authorization Request',
      message: `Are you sure you want to cancel the authorization request for Asset #${request.asset_id}?`,
      confirmText: 'Cancel Request',
      confirmVariant: 'danger',
      onConfirm: async () => {
        try {
          const res = await fetch(`${API_BASE}/user/authorization_requests/${request.id}`, {
            method: 'DELETE',
            headers: getAuthHeaders(),
          })
          if (!res.ok) throw new Error('Failed to cancel authorization request')
          showAlert('Authorization request was cancelled.')
          setConfirmDialog({ isOpen: false, title: '', message: '', onConfirm: null })
          loadData()
        } catch (err) {
          showAlert(err.message, 'error')
        }
      },
    })
  }

  // --- ASSET DIAGNOSTICS (PORT SCAN & HOST CHECK) ---
  const handleOpenDiagnostics = (asset, mode) => {
    if (!asset) return

    if (!isAdmin && ['private_page', 'private', 'internal'].includes(asset.asset_type)) {
      const isAuthorized = authRequests.some(
        (r) => r.asset_id === asset.id && r.status === 'accepted'
      )
      if (!isAuthorized) {
        showAlert(
          `Asset "${asset.name}" is a private page and requires administrator approval before diagnostics.`,
          'error'
        )
        setRequestAuthModal({ isOpen: true, preselectedAssetId: asset.id })
        return
      }
    }

    setDiagModal((prev) => ({
      isOpen: true,
      asset,
      mode,
      openSeq: prev.openSeq + 1,
    }))
  }

  const handleFullScanStateChange = (asset, isRunning, runId) => {
    setActiveFullScan((current) => {
      if (isRunning) return { asset, runId }
      return current?.runId === runId ? null : current
    })
  }

  const handleDiagnosticsComplete = (asset, mode, result) => {
    setAssetDiagnostics((prev) => ({
      ...prev,
      [asset.id]: {
        ...prev[asset.id],
        ...(mode === 'full_scan'
          ? {
              fullScan: result,
              ...(result?.modules?.host_check && !result.modules.host_check.skipped
                ? { hostCheck: result.modules.host_check }
                : {}),
              ...(result?.modules?.port_scan && !result.modules.port_scan.skipped
                ? { portScan: result.modules.port_scan }
                : {}),
              ...(result?.modules?.dns_lookup && !result.modules.dns_lookup.skipped
                ? { dnsLookup: result.modules.dns_lookup }
                : {}),
              ...(result?.modules?.http_check && !result.modules.http_check.skipped
                ? { httpCheck: result.modules.http_check }
                : {}),
              ...(result?.modules?.tls_check && !result.modules.tls_check.skipped
                ? { tlsCheck: result.modules.tls_check }
                : {}),
              ...(result?.modules?.host_discovery && !result.modules.host_discovery.skipped
                ? { hostDiscovery: result.modules.host_discovery }
                : {}),
            }
          : mode === 'port_scan'
          ? { portScan: result }
          : mode === 'host_check'
            ? { hostCheck: result }
            : mode === 'dns_lookup'
              ? { dnsLookup: result }
              : mode === 'http_check'
                ? { httpCheck: result }
                : mode === 'tls_check'
                  ? { tlsCheck: result }
                  : { hostDiscovery: result }),
      },
    }))

    if (mode === 'full_scan') {
      const completed = result?.summary?.completed ?? 0
      const total = result?.summary?.total_modules ?? 0
      const failed = result?.summary?.failed ?? 0
      showAlert(
        `Full scan finished for "${asset.name}": ${completed}/${total} module(s) succeeded${failed ? `, ${failed} failed` : ''}.`,
        result?.error ? 'error' : 'success'
      )
    } else if (mode === 'port_scan') {
      const openCount = result?.summary?.open ?? 0
      const totalCount = result?.summary?.total ?? 0
      showAlert(`Port scan finished for "${asset.name}": ${openCount}/${totalCount} open.`)
    } else if (mode === 'host_check') {
      showAlert(
        `Host check for "${asset.name}": ${result?.online ? 'Online' : 'Offline'} (${result?.response_time_ms ?? 0} ms).`,
        result?.online ? 'success' : 'error'
      )
    } else if (mode === 'dns_lookup') {
      const recordCount = Object.values(result?.records || {}).reduce(
        (sum, items) => sum + (Array.isArray(items) ? items.length : 0),
        0
      )
      showAlert(
        `DNS lookup finished for "${asset.name}": ${recordCount} record(s) found.`,
        result?.error ? 'error' : 'success'
      )
    } else if (mode === 'http_check') {
      showAlert(
        `HTTP check finished for "${asset.name}": ${result?.status_code ?? 'no response'} (${result?.response_time_ms ?? 0} ms).`,
        result?.error ? 'error' : 'success'
      )
    } else if (mode === 'tls_check') {
      showAlert(
        `TLS check finished for "${asset.name}": ${result?.valid ? 'valid certificate' : 'invalid / failed'} (${result?.tls_version || 'unknown TLS'}).`,
        result?.error || result?.valid === false ? 'error' : 'success'
      )
    } else {
      showAlert(
        `Host discovery finished for "${result?.network || asset.name}": ${result?.summary?.discovered ?? 0}/${result?.summary?.scanned_hosts ?? 0} host(s) responded.`,
        result?.error ? 'error' : 'success'
      )
    }

    loadData()
  }

  return (
    <div className={`dashboard-shell ${isAdmin ? 'dashboard-shell-admin' : 'dashboard-shell-user'}`}>
      <aside className="dashboard-sidebar">
        <div className="dashboard-sidebar-label">Workspace</div>
        <div className="dashboard-role">
          <span className="dashboard-role-indicator" />
          {isAdmin ? 'Administrator' : 'User'}
        </div>
        <nav className="dashboard-navigation" aria-label="Dashboard sections">
          {navigation.map((item) => (
            <button
              className={`dashboard-nav-link ${activeTab === item.target ? 'is-active' : ''}`}
              type="button"
              onClick={() => setActiveTab(item.target)}
              key={item.target}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      <main className="dashboard-content" id="overview">
        <header className="dashboard-page-header">
          <div>
            <p className="dashboard-eyebrow">NetScope / {isAdmin ? 'Administration' : 'User Workspace'}</p>
            <h1>
              {activeTab === 'scans'
                ? 'Run a diagnostic scan'
                : isAdmin
                  ? 'Admin Dashboard'
                  : activeTab === 'overview'
                    ? 'Your network, at a glance'
                    : 'Your workspace'}
            </h1>
            <p className="dashboard-description">
              {activeTab === 'scans'
                ? 'Pick a diagnostic, choose the target asset, and launch the scan from one place.'
                : isAdmin
                  ? 'Manage accounts, monitor network assets, review authorizations, and understand diagnostic activity.'
                  : 'Review your assets, authorization requests, and recent analysis results.'}
            </p>
          </div>
          <div className="dashboard-actions-bar">
            <button
              className="dashboard-refresh-btn"
              type="button"
              onClick={loadData}
              disabled={isLoading}
              title="Refresh dashboard data"
            >
              <RefreshCw size={14} className={isLoading ? 'is-spinning' : ''} />
              {isLoading ? 'Syncing...' : 'Refresh'}
            </button>
          </div>
        </header>

        {alert && (
          <div
            className={`dashboard-alert ${alert.type === 'error' ? 'dashboard-alert-error' : 'dashboard-alert-success'}`}
            role="status"
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              {alert.type === 'error' ? <AlertCircle size={16} /> : <CheckCircle2 size={16} />}
              <span>{alert.message}</span>
            </div>
            <button type="button" onClick={() => setAlert(null)} aria-label="Dismiss alert">
              &times;
            </button>
          </div>
        )}

        {/* OVERVIEW */}
        {activeTab === 'overview' && (
          <DashboardOverview
            isAdmin={isAdmin}
            assets={assets}
            authRequests={authRequests}
            scanRuns={scanRuns}
            assetDiagnostics={assetDiagnostics}
            activeScan={activeFullScan}
            onAddAsset={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
            onViewAssets={() => setActiveTab('assets')}
            onViewScans={() => setActiveTab('scans')}
            onViewRequests={() => setActiveTab('requests')}
            onViewActivity={() => setActiveTab('activity')}
            onRunScan={handleOpenDiagnostics}
          />
        )}

        {/* SCANS SECTION */}
        {activeTab === 'scans' && (
          <ScansPossibleSection
            assets={assets}
            authRequests={authRequests}
            onRunScan={handleOpenDiagnostics}
            onAddAsset={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
            onViewAuthorizations={() => setActiveTab('requests')}
          />
        )}

        {/* MAIN CONTENT SECTIONS */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Assets Section (Both Admin and User) */}
          {activeTab === 'assets' && (
            <DashboardPanel
              id="assets"
              title={isAdmin ? 'Monitored Assets' : 'My Monitored Assets'}
              description={
                isAdmin
                  ? 'All network targets, servers, and devices monitored across NetScope.'
                  : 'Manage your assets and web pages. Private pages require administrator approval before scanning.'
              }
              className="dashboard-panel-full"
            >
              <AssetsTable
                assets={assets}
                users={isAdmin ? users : (effectiveUser ? [effectiveUser] : [])}
                authRequests={authRequests}
                assetDiagnostics={assetDiagnostics}
                isAdmin={isAdmin}
                onAdd={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
                onEdit={(asset) => setAssetModal({ isOpen: true, isEdit: true, data: asset })}
                onDelete={handleDeleteAsset}
                onRunScan={handleOpenDiagnostics}
                onRequestAuth={!isAdmin ? (asset) => setRequestAuthModal({ isOpen: true, preselectedAssetId: asset.id }) : undefined}
              />
            </DashboardPanel>
          )}

          {/* Accounts Section (Admin Only) */}
          {isAdmin && activeTab === 'accounts' && (
            <DashboardPanel
              id="accounts"
              title="User Accounts"
              description="Manage registered user credentials, roles, and permissions."
              className="dashboard-panel-full"
            >
              <UsersTable
                users={users}
                onAdd={() => setUserModal({ isOpen: true, isEdit: false, data: null })}
                onEdit={(user) => setUserModal({ isOpen: true, isEdit: true, data: user })}
                onDelete={handleDeleteUser}
              />
            </DashboardPanel>
          )}

          {/* Authorization Requests Section */}
          {activeTab === 'requests' && (
            <DashboardPanel
              id="requests"
              title={isAdmin ? 'Authorization Requests' : 'Ownership Authorizations'}
              description={
                isAdmin
                  ? 'Pending verification documents for scanning approval.'
                  : 'Administrator authorization submitted for private page scanning permissions.'
              }
              className="dashboard-panel-full"
            >
              <AuthRequestsTable
                requests={authRequests}
                assets={assets}
                isAdmin={isAdmin}
                onAccept={(req) => handleUpdateAuthRequest(req, 'accepted')}
                onReject={(req) => handleUpdateAuthRequest(req, 'rejected')}
                onDelete={handleDeleteAuthRequest}
                onRequestAuth={!isAdmin ? () => setRequestAuthModal({ isOpen: true, preselectedAssetId: null }) : undefined}
              />
            </DashboardPanel>
          )}

          {/* Scan Runs / Activity Section */}
          {activeTab === 'activity' && (
            <DashboardPanel
              id="activity"
              title={isAdmin ? 'Network Activity & Diagnostic Runs' : 'My Diagnostic Runs'}
              description={
                isAdmin
                  ? 'History of network diagnostics, traffic analyses, and asset scans.'
                  : 'Diagnostic results and historical analyses executed against your assets.'
              }
              className="dashboard-panel-full"
            >
              <ScanRunsTable
                scanRuns={scanRuns}
                assets={assets}
                isAdmin={isAdmin}
                onViewDetails={(scan) => setScanModal({ isOpen: true, scan })}
                onNewScan={() => setActiveTab('scans')}
              />
            </DashboardPanel>
          )}
        </div>
      </main>

      {/* DIALOGS & MODALS */}
      {isAdmin && (
        <UserModal
          isOpen={userModal.isOpen}
          isEdit={userModal.isEdit}
          initialData={userModal.data}
          onClose={() => setUserModal({ isOpen: false, isEdit: false, data: null })}
          onSave={handleSaveUser}
        />
      )}

      <AssetModal
        isOpen={assetModal.isOpen}
        isEdit={assetModal.isEdit}
        initialData={assetModal.data}
        users={isAdmin ? users : (effectiveUser ? [effectiveUser] : [])}
        showUserSelect={isAdmin}
        onClose={() => setAssetModal({ isOpen: false, isEdit: false, data: null })}
        onSave={handleSaveAsset}
      />

      <RequestAuthModal
        isOpen={requestAuthModal.isOpen}
        assets={assets}
        preselectedAssetId={requestAuthModal.preselectedAssetId}
        onClose={() => setRequestAuthModal({ isOpen: false, preselectedAssetId: null })}
        onSave={handleCreateAuthRequest}
      />

      <ConfirmDialog
        isOpen={confirmDialog.isOpen}
        title={confirmDialog.title}
        message={confirmDialog.message}
        confirmText={confirmDialog.confirmText}
        confirmVariant={confirmDialog.confirmVariant}
        onConfirm={confirmDialog.onConfirm}
        onClose={() => setConfirmDialog({ isOpen: false, title: '', message: '', onConfirm: null })}
      />

      <ScanDetailsModal
        isOpen={scanModal.isOpen}
        scan={scanModal.scan}
        onClose={() => setScanModal({ isOpen: false, scan: null })}
      />

      {diagModal.isOpen && (
        <AssetDiagnosticsModal
          key={`${diagModal.asset?.id || 'none'}-${diagModal.mode}-${diagModal.openSeq}`}
          isOpen={diagModal.isOpen}
          asset={diagModal.asset}
          initialMode={diagModal.mode}
          initialResults={diagModal.asset ? assetDiagnostics[diagModal.asset.id] : null}
          onClose={() => setDiagModal((prev) => ({ ...prev, isOpen: false }))}
          onScanComplete={handleDiagnosticsComplete}
          onFullScanStateChange={(asset, isRunning) =>
            handleFullScanStateChange(asset, isRunning, diagModal.openSeq)
          }
        />
      )}
    </div>
  )
}
