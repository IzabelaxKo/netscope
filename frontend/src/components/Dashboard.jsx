import { useState, useEffect, useCallback } from 'react'
import Cookies from 'js-cookie'
import {
  RefreshCw,
  Users,
  Server,
  Activity,
  FileCheck,
  AlertCircle,
  CheckCircle2,
  ArrowRight,
  ShieldCheck,
  Lock,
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

const API_BASE = 'http://127.0.0.1:5000'

const adminNavigation = [
  { label: 'Overview', target: 'overview' },
  { label: 'Assets', target: 'assets' },
  { label: 'Accounts', target: 'accounts' },
  { label: 'Requests', target: 'requests' },
  { label: 'Activity', target: 'activity' },
]

const userNavigation = [
  { label: 'Overview', target: 'overview' },
  { label: 'My assets', target: 'assets' },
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

function UserDashboardOverview({
  assets,
  authRequests,
  scanRuns,
  onAddAsset,
  onViewAssets,
  onViewRequests,
  onViewActivity,
}) {
  const pendingRequests = authRequests.filter((request) => request.status === 'pending').length
  const privateAssetsNeedingAuthorization = assets.filter((asset) => {
    const needsAuthorization = ['private_page', 'private', 'internal'].includes(asset.asset_type)
    const hasRequest = authRequests.some(
      (request) => request.asset_id === asset.id && ['accepted', 'pending'].includes(request.status)
    )
    return needsAuthorization && !hasRequest
  }).length
  const recentScans = [...scanRuns]
    .sort((first, second) => Number(second.id) - Number(first.id))
    .slice(0, 2)

  let nextStep
  if (pendingRequests > 0) {
    nextStep = {
      message: `${pendingRequests} ownership ${pendingRequests === 1 ? 'request is' : 'requests are'} waiting for review.`,
      action: 'Review authorizations',
      onClick: onViewRequests,
    }
  } else if (privateAssetsNeedingAuthorization > 0) {
    nextStep = {
      message: `${privateAssetsNeedingAuthorization} private ${privateAssetsNeedingAuthorization === 1 ? 'asset needs' : 'assets need'} ownership proof before scanning.`,
      action: 'View assets',
      onClick: onViewAssets,
    }
  } else if (assets.length === 0) {
    nextStep = {
      message: 'Add a device or website to start tracking assets and running analyses.',
      action: 'Add an asset',
      onClick: onAddAsset,
    }
  } else if (scanRuns.length === 0) {
    nextStep = {
      message: 'No analyses have been run yet. Choose an asset to start your first scan.',
      action: 'Choose an asset',
      onClick: onViewAssets,
    }
  } else {
    nextStep = {
      message: 'Review your latest analyses or open an asset to run another scan.',
      action: 'View analysis history',
      onClick: onViewActivity,
    }
  }

  return (
    <section className="dashboard-user-overview" aria-label="Workspace overview">
      <aside className="dashboard-user-guidance" aria-labelledby="dashboard-next-steps-title">
        <div>
          <p className="dashboard-eyebrow">Workspace</p>
          <h2 id="dashboard-next-steps-title">Next steps</h2>
        </div>
        <p>{nextStep.message}</p>
        <button className="dashboard-guidance-action" type="button" onClick={nextStep.onClick}>
          {nextStep.action} <ArrowRight size={15} />
        </button>
      </aside>

      <div className="landing-preview-card dashboard-user-preview-card">
        <div className="terminal-header">
          <span className="terminal-title">NetScope workspace</span>
          <span className="preview-live dashboard-preview-label">Overview</span>
        </div>

        <div className="terminal-body">
          <div className="preview-toolbar">
            <div>
              <span className="preview-eyebrow">Workspace snapshot</span>
              <strong>{assets.length} {assets.length === 1 ? 'asset' : 'assets'} monitored</strong>
            </div>
            <Activity size={17} className="dashboard-preview-icon" aria-hidden="true" />
          </div>

          <div className="preview-kpis">
            <div>
              <span>Assets</span>
              <strong>{assets.length}</strong>
            </div>
            <div>
              <span>Analyses</span>
              <strong>{scanRuns.length}</strong>
            </div>
            <div>
              <span>In review</span>
              <strong className={pendingRequests ? 'preview-warning' : 'preview-positive'}>
                {pendingRequests}
              </strong>
            </div>
          </div>

          <div className="preview-events dashboard-user-events">
            {recentScans.length ? recentScans.map((scan) => {
              const asset = assets.find((item) => item.id === scan.asset_id)
              const status = (scan.status || 'pending').toLowerCase()
              const statusTone = status === 'completed'
                ? 'success'
                : status === 'failed'
                  ? 'error'
                  : ['pending', 'running', 'in_progress'].includes(status)
                    ? 'warning'
                  : 'neutral'

              return (
                <div className="preview-event" key={scan.id}>
                  <span className={`preview-event-icon dashboard-event-icon-${statusTone}`}>
                    <Activity size={14} />
                  </span>
                  <div>
                    <strong>{asset?.name || `Asset #${scan.asset_id}`}</strong>
                    <span>Analysis #{scan.id}</span>
                  </div>
                  <span className={`preview-event-state dashboard-event-state-${statusTone}`}>
                    {status}
                  </span>
                </div>
              )
            }) : (
              <div className="dashboard-user-no-activity">
                <span className="preview-event-icon preview-event-blue">
                  <Activity size={14} />
                </span>
                <div>
                  <strong>No analyses yet</strong>
                  <span>Add an asset to get started</span>
                </div>
              </div>
            )}
          </div>
        </div>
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
              <Lock size={12} /> Private page — ownership proof required before running.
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
                  ? 'Verify ownership of a private page to unlock additional diagnostics as they ship.'
                  : 'Add a private page and verify ownership to unlock additional diagnostics as they ship.'}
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
            ? `Asset "${formData.name}" created. Remember to submit physical ownership proof before running scans.`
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
      if (!res.ok) throw new Error(`Failed to update request`)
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
      showAlert('Physical ownership proof submitted! An administrator will review your request.')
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
          `Asset "${asset.name}" is a private page and requires proof of physical possession before diagnostics.`,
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

  const handleDiagnosticsComplete = (asset, mode, result) => {
    setAssetDiagnostics((prev) => ({
      ...prev,
      [asset.id]: {
        ...prev[asset.id],
        ...(mode === 'port_scan'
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

    if (mode === 'port_scan') {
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

  // Dynamic Stat Cards
  const adminStats = [
    { label: 'Registered accounts', value: users.length, note: `${users.filter((u) => u.role === 'admin').length} administrator accounts`, icon: Users, tone: 'info' },
    { label: 'Monitored assets', value: assets.length, note: 'Network nodes and services', icon: Server, tone: 'info' },
    { label: 'Pending authorizations', value: authRequests.filter((r) => r.status === 'pending').length, note: 'Awaiting review', icon: FileCheck, tone: 'warning' },
    { label: 'Diagnostic runs', value: scanRuns.length, note: `${scanRuns.filter((s) => s.status === 'completed').length} completed analyses`, icon: Activity, tone: 'info' },
  ]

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
            <h1>{isAdmin ? 'Admin Dashboard' : activeTab === 'overview' ? 'Your network, at a glance' : 'Your workspace'}</h1>
            <p className="dashboard-description">
              {isAdmin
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

        {/* STATS SECTION */}
        {isAdmin ? (
          <section className="dashboard-stat-grid" aria-label="Summary">
            {adminStats.map((item) => (
              <article className="dashboard-stat-card" key={item.label}>
                <div className="dashboard-stat-heading">
                  <h2>{item.label}</h2>
                  <span className={`dashboard-stat-icon dashboard-stat-icon-${item.tone}`} aria-hidden="true">
                    <item.icon size={18} />
                  </span>
                </div>
                <p className="dashboard-stat-value">{isLoading ? '...' : item.value}</p>
                <p className="dashboard-stat-note">{item.note}</p>
              </article>
            ))}
          </section>
        ) : activeTab === 'overview' ? (
          <>
            <UserDashboardOverview
              assets={assets}
              authRequests={authRequests}
              scanRuns={scanRuns}
              onAddAsset={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
              onViewAssets={() => setActiveTab('assets')}
              onViewRequests={() => setActiveTab('requests')}
              onViewActivity={() => setActiveTab('activity')}
            />
            <ScansPossibleSection
              assets={assets}
              authRequests={authRequests}
              onRunScan={handleOpenDiagnostics}
              onAddAsset={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
              onViewAuthorizations={() => setActiveTab('requests')}
            />
          </>
        ) : null}

        {/* MAIN CONTENT SECTIONS */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* Assets Section (Both Admin and User) */}
          {(activeTab === 'assets' || (isAdmin && activeTab === 'overview')) && (
            <DashboardPanel
              id="assets"
              title={isAdmin ? 'Monitored Assets' : 'My Monitored Assets'}
              description={
                isAdmin
                  ? 'All network targets, servers, and devices monitored across NetScope.'
                  : 'Manage your assets and web pages. Private pages require proof of physical possession before scanning.'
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
          {isAdmin && (activeTab === 'overview' || activeTab === 'accounts') && (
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
          {(activeTab === 'requests' || (isAdmin && activeTab === 'overview')) && (
            <DashboardPanel
              id="requests"
              title={isAdmin ? 'Authorization Requests' : 'Ownership Authorizations'}
              description={
                isAdmin
                  ? 'Pending verification documents for scanning approval.'
                  : 'Proof of physical ownership submitted for private page scanning permissions.'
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
          {(activeTab === 'activity' || (isAdmin && activeTab === 'overview')) && (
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
                onNewScan={!isAdmin ? () => setActiveTab('assets') : undefined}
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
        />
      )}
    </div>
  )
}
