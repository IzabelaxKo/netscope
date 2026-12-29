import { useMemo, useState } from 'react'
import {
  AlertCircle,
  ArrowRight,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react'
import {
  RESTRICTED_ASSET_TYPES,
  SCAN_CATALOG,
} from '../../constants/scans.js'
import { getScanTypeLabel } from '../../utils/scanReport.js'
import { getPortfolioInsights } from '../../utils/portfolioInsights.js'

export function DashboardLoadState({ isLoading, error, onRetry }) {
  if (isLoading) {
    return (
      <div className="dashboard-load-state" role="status" aria-live="polite">
        <RefreshCw size={18} className="is-spinning" aria-hidden="true" />
        <span>Loading dashboard data...</span>
      </div>
    )
  }

  return (
    <div className="dashboard-load-state is-error" role="alert">
      <div className="dashboard-load-message">
        <AlertCircle size={18} aria-hidden="true" />
        <div>
          <strong>Dashboard data is unavailable</strong>
          <p>{error}</p>
        </div>
      </div>
      <button className="action-btn action-btn-outline" type="button" onClick={onRetry}>
        <RefreshCw size={14} />
        Retry
      </button>
    </div>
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

function PortfolioSnapshot({
  assets,
  scanRuns,
  authRequests,
  onViewScan,
  onRunScan,
  onViewRequests,
}) {
  const insights = useMemo(
    () => getPortfolioInsights(assets, scanRuns),
    [assets, scanRuns],
  )
  const trendPoints = insights.trend.map((point, index) => {
    const x = insights.trend.length > 1
      ? 8 + (index / (insights.trend.length - 1)) * 84
      : 50
    const y = 88 - (point.score / 100) * 70
    return `${x},${y}`
  }).join(' ')
  const latestTrend = insights.trend[insights.trend.length - 1]
  const priorTrend = insights.trend[insights.trend.length - 2]
  const trendDelta = latestTrend && priorTrend && latestTrend.assetId === priorTrend.assetId
    ? latestTrend.score - priorTrend.score
    : null
  const getAuthorizationStatus = (assetId) =>
    authRequests.find((item) => item.asset_id === assetId)?.status

  return (
    <section className="portfolio-snapshot" aria-labelledby="portfolio-snapshot-title">
      <div className="portfolio-section-heading">
        <div>
          <p className="dashboard-eyebrow">Portfolio health</p>
          <h2 id="portfolio-snapshot-title">Your monitored estate</h2>
        </div>
        <span className="portfolio-confidence-note">
          <ShieldCheck size={13} />
          Based on observed scan checks
        </span>
      </div>

      <div className="portfolio-summary-grid">
        <article className="portfolio-score-panel">
          <div className="portfolio-score-heading">
            <div>
              <span className="portfolio-label">Baseline posture</span>
              <strong className="portfolio-score-value">
                {insights.averageScore == null ? '—' : `${insights.averageScore}%`}
              </strong>
            </div>
            <span className={`portfolio-score-icon ${
              insights.averageScore == null
                ? 'is-neutral'
                : insights.averageScore >= 80
                  ? 'is-good'
                  : 'is-review'
            }`}>
              {insights.averageScore != null && insights.averageScore >= 80
                ? <ShieldCheck size={18} />
                : <ShieldAlert size={18} />}
            </span>
          </div>
          <p>
            {insights.assessedAssetCount
              ? `Scored across ${insights.assessedAssetCount} asset${insights.assessedAssetCount === 1 ? '' : 's'} with completed HTTP/TLS checks.`
              : 'Run a full scan with HTTP or TLS checks to establish a baseline.'}
          </p>
          <div className="portfolio-score-track" aria-hidden="true">
            <span style={{ width: `${insights.averageScore ?? 0}%` }} />
          </div>
        </article>

        <article className="portfolio-stat-panel">
          <span className="portfolio-label">Scan coverage</span>
          <strong>{insights.coverage}%</strong>
          <span>{assets.length ? `${insights.scannedAssetCount} of ${assets.length} assets have a completed scan` : 'Add assets to begin monitoring'}</span>
        </article>

        <article className="portfolio-stat-panel">
          <span className="portfolio-label">Needs review</span>
          <strong className={insights.reviewCount ? 'is-warning' : 'is-positive'}>
            {insights.reviewCount}
          </strong>
          <span>Assets missing a baseline or with checks to review</span>
        </article>

        <article className="portfolio-trend-panel">
          <div className="portfolio-trend-heading">
            <span className="portfolio-label">Recent posture trend</span>
            {trendDelta != null && (
              <span className={trendDelta >= 0 ? 'is-positive' : 'is-warning'}>
                <TrendingUp size={13} />
                {trendDelta > 0 ? '+' : ''}{trendDelta} pts
              </span>
            )}
          </div>
          {insights.trend.length > 1 ? (
            <svg
              className="portfolio-trend-chart"
              viewBox="0 0 100 100"
              role="img"
              aria-label={`Recent scored scan trend. Latest score ${latestTrend.score} percent.`}
            >
              <line x1="5" x2="95" y1="18" y2="18" />
              <line x1="5" x2="95" y1="53" y2="53" />
              <line x1="5" x2="95" y1="88" y2="88" />
              <polyline points={trendPoints} />
              <circle
                cx={Number(trendPoints.split(' ').at(-1)?.split(',')[0])}
                cy={Number(trendPoints.split(' ').at(-1)?.split(',')[1])}
                r="3"
              />
            </svg>
          ) : (
            <p className="portfolio-trend-empty">More scored scans will build your trend.</p>
          )}
          <span className="portfolio-trend-footnote">Last {insights.trend.length} scored runs · no prediction</span>
        </article>
      </div>

      <div className="portfolio-attention-panel">
        <div className="portfolio-attention-heading">
          <div>
            <h3>Attention queue</h3>
            <p>Start with assets that are unscanned or have baseline checks to review.</p>
          </div>
        </div>
        {insights.attention.length ? (
          <ul className="portfolio-attention-list">
            {insights.attention.map((row) => {
              const authorizationStatus = getAuthorizationStatus(row.asset.id)
              const needsAuthorization =
                RESTRICTED_ASSET_TYPES.includes(row.asset.asset_type) &&
                authorizationStatus !== 'accepted'
              return (
                <li key={row.asset.id}>
                  <div className="portfolio-asset-identity">
                    <strong>{row.asset.name}</strong>
                    <code>{row.asset.target}</code>
                  </div>
                  <div className="portfolio-asset-reason">
                    {row.score == null
                      ? row.latestScan?.status === 'failed'
                        ? 'Latest scan failed'
                        : 'No scored baseline'
                      : `${row.failedControls.length} check${row.failedControls.length === 1 ? '' : 's'} to review`}
                    <span className="portfolio-score-small">
                      {row.score == null ? 'No score' : `${row.score}%`}
                    </span>
                  </div>
                  {needsAuthorization ? (
                    <button
                      className="action-btn action-btn-outline"
                      type="button"
                      onClick={onViewRequests}
                    >
                      {authorizationStatus === 'pending' ? 'Approval pending' : 'Request approval'}
                    </button>
                  ) : row.latestScan ? (
                    <button
                      className="action-btn action-btn-outline"
                      type="button"
                      onClick={() => onViewScan(row.latestScan)}
                    >
                      Review scan
                    </button>
                  ) : (
                    <button
                      className="action-btn action-btn-outline"
                      type="button"
                      onClick={() => onRunScan(row.asset, 'full_scan')}
                    >
                      Run baseline
                    </button>
                  )}
                </li>
              )
            })}
          </ul>
        ) : (
          <p className="portfolio-attention-empty">
            {assets.length ? 'No assets currently need review based on available scan data.' : 'Add your first asset to start building a portfolio view.'}
          </p>
        )}
      </div>
    </section>
  )
}

export function DashboardOverview({
  assets,
  authRequests,
  scanRuns,
  assetDiagnostics,
  activeScan,
  userEmail,
  onAddAsset,
  onViewRequests,
  onViewActivity,
  onViewScan,
  onRunScan,
}) {
  const [selectedAssetId, setSelectedAssetId] = useState('')
  const pendingRequests = authRequests.filter((request) => request.status === 'pending')
  const completedScans = scanRuns.filter((scan) => scan.status === 'completed')
  const failedScans = scanRuns.filter((scan) => scan.status === 'failed')

  const sortedScans = useMemo(
    () =>
      [...scanRuns].sort((first, second) => Number(second.id) - Number(first.id)),
    [scanRuns],
  )

  const latestScanByAsset = useMemo(() => {
    const map = new Map()
    sortedScans.forEach((scan) => {
      if (!map.has(scan.asset_id)) {
        map.set(scan.asset_id, scan)
      }
    })
    return map
  }, [sortedScans])

  const keyAsset = useMemo(() => {
    if (activeScan?.asset) return activeScan.asset
    const scannedAsset = assets.find((asset) => latestScanByAsset.has(asset.id))
    if (scannedAsset) return scannedAsset
    const diagnosticsAsset = assets.find(
      (asset) => {
        const diagnostics = assetDiagnostics[asset.id]
        return diagnostics && Object.keys(diagnostics).length > 0
      },
    )
    if (diagnosticsAsset) return diagnosticsAsset
    return assets[0] || null
  }, [assets, activeScan, latestScanByAsset, assetDiagnostics])

  const selectedAsset =
    assets.find((asset) => String(asset.id) === selectedAssetId) || keyAsset

  const selectedAssetRestricted = useMemo(
    () => Boolean(selectedAsset && RESTRICTED_ASSET_TYPES.includes(selectedAsset.asset_type)),
    [selectedAsset],
  )

  const selectedAssetAuthorized = useMemo(
    () =>
      !selectedAssetRestricted ||
      authRequests.some(
        (request) => request.asset_id === selectedAsset.id && request.status === 'accepted',
      ),
    [selectedAssetRestricted, selectedAsset, authRequests],
  )

  const recentScans = sortedScans.slice(0, 5)

  return (
    <section className="minimal-overview" aria-label="Dashboard overview">
      <div className="overview-greeting">
        <p>Hi <strong>{userEmail || 'there'}</strong>, what should we do for you?</p>
      </div>

      <div className="minimal-stats">
        <div className="minimal-stat">
          <span>Assets</span>
          <strong>{assets.length}</strong>
        </div>
        <div className="minimal-stat">
          <span>Pending</span>
          <strong>{pendingRequests.length}</strong>
        </div>
        <div className="minimal-stat">
          <span>Completed</span>
          <strong>{completedScans.length}</strong>
        </div>
        <div className="minimal-stat">
          <span>Failed</span>
          <strong>{failedScans.length}</strong>
        </div>
      </div>

      <PortfolioSnapshot
        assets={assets}
        scanRuns={scanRuns}
        authRequests={authRequests}
        onViewScan={onViewScan}
        onRunScan={onRunScan}
        onViewRequests={onViewRequests}
      />

      <div className="minimal-target-bar">
        {selectedAsset ? (
          <>
            <div className="minimal-target-selection">
              <div className="minimal-target-info">
                <strong>{selectedAsset.name}</strong>
                <code>{selectedAsset.target}</code>
              </div>
              <label className="minimal-site-select">
                <span>Site to scan</span>
                <select
                  aria-label="Site to scan"
                  value={String(selectedAsset.id)}
                  onChange={(event) => setSelectedAssetId(event.target.value)}
                >
                  {assets.map((asset) => (
                    <option key={asset.id} value={String(asset.id)}>
                      {asset.name} — {asset.target}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {selectedAssetAuthorized ? (
              <button
                className="action-btn action-btn-primary"
                type="button"
                onClick={() => onRunScan(selectedAsset, 'full_scan')}
                disabled={Boolean(activeScan)}
              >
                <Play size={13} />
                {activeScan ? 'Scanning...' : 'Run full scan'}
              </button>
            ) : (
              <button
                className="action-btn action-btn-outline"
                type="button"
                onClick={onViewRequests}
              >
                Request auth
              </button>
            )}
          </>
        ) : (
          <>
            <div className="minimal-target-selection">
              <div className="minimal-target-info">
                <span className="minimal-muted">No assets yet</span>
              </div>
            </div>
            <button className="action-btn action-btn-primary" type="button" onClick={onAddAsset}>
              Add asset
            </button>
          </>
        )}
      </div>

      <section className="dashboard-panel minimal-recent" aria-labelledby="minimal-recent-title">
        <div className="minimal-recent-head">
          <h2 id="minimal-recent-title">Recent scans</h2>
          <button className="dashboard-scan-link" type="button" onClick={onViewActivity}>
            All <ArrowRight size={13} />
          </button>
        </div>

        {recentScans.length ? (
          <ul className="minimal-list">
            {recentScans.map((scan) => {
              const eventAsset = assets.find((item) => item.id === scan.asset_id)
              const status = getScanStatusMeta(scan.status)
              return (
                <li key={scan.id}>
                  <button
                    className="minimal-list-row"
                    type="button"
                    onClick={() => onViewScan(scan)}
                    aria-label={`View ${getScanTypeLabel(scan)} scan for ${eventAsset?.name || `asset ${scan.asset_id}`}`}
                  >
                    <span className="minimal-list-main">
                      <strong>{eventAsset?.name || `Asset #${scan.asset_id}`}</strong>
                      <span>{getScanTypeLabel(scan)}</span>
                    </span>
                    <span className="minimal-list-meta">
                      <span className={`badge ${status.className}`}>{status.label}</span>
                      <time>{formatOverviewTimestamp(scan.created_at)}</time>
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
        ) : (
          <p className="minimal-empty">No scans yet.</p>
        )}
      </section>
    </section>
  )
}

function ScanCard({ scan, assets, authRequests, onRun, onAddAsset }) {
  const [selectedAssetId, setSelectedAssetId] = useState('')
  const assetMap = useMemo(
    () => new Map(assets.map((asset) => [String(asset.id), asset])),
    [assets],
  )
  const selectedAsset = assetMap.get(selectedAssetId) || assets[0]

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

export function ScansPossibleSection({
  assets,
  authRequests,
  onRunScan,
  onAddAsset,
  onViewAuthorizations,
}) {
  const availableScans = useMemo(
    () => SCAN_CATALOG.filter((scan) => !scan.requiresVerification),
    [],
  )
  const lockedScans = useMemo(
    () => SCAN_CATALOG.filter((scan) => scan.requiresVerification),
    [],
  )
  const hasRestrictedAssets = useMemo(
    () => assets.some((asset) => RESTRICTED_ASSET_TYPES.includes(asset.asset_type)),
    [assets],
  )
  const verifiedAssets = useMemo(
    () =>
      assets.filter((asset) =>
        authRequests.some(
          (request) => request.asset_id === asset.id && request.status === 'accepted',
        ),
      ).length,
    [assets, authRequests],
  )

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
                  ? 'Get administrator approval for a private page to unlock additional scans as they ship.'
                  : 'Add a private page and request administrator approval to unlock additional scans as they ship.'}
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
