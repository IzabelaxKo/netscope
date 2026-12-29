import React, { useState, useEffect, useCallback, useMemo } from 'react'
import {
  RefreshCw,
  AlertCircle,
  CheckCircle2,
  Menu,
  X,
} from 'lucide-react'

import UsersTable from './admin/UsersTable.jsx'
import AssetsTable from './admin/AssetsTable.jsx'
import AuthRequestsTable from './admin/AuthRequestsTable.jsx'
import ScanRunsTable from './admin/ScanRunsTable.jsx'
import {
  UserModal,
  AssetModal,
  ConfirmDialog,
  RequestAuthModal,
} from './admin/Modals.jsx'
import AssetDiagnosticsModal from './admin/AssetDiagnosticsModal.jsx'
import {
  DashboardLoadState,
  DashboardOverview,
  ScansPossibleSection,
} from './dashboard/DashboardViews.jsx'
import ScanReportPage from '../pages/ScanReportPage.jsx'
import useDashboardNavigation from '../hooks/useDashboardNavigation.js'
import { admin, auth, user } from '../api/client.js'

const MemoizedUsersTable = React.memo(UsersTable)
const MemoizedAssetsTable = React.memo(AssetsTable)
const MemoizedAuthRequestsTable = React.memo(AuthRequestsTable)
const MemoizedScanRunsTable = React.memo(ScanRunsTable)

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
  { label: 'Assets', target: 'assets' },
  { label: 'Scans', target: 'scans' },
  { label: 'Requests', target: 'requests' },
  { label: 'Activity', target: 'activity' },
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

export default function Dashboard({ isAdmin, currentUser }) {
  const navigation = isAdmin ? adminNavigation : userNavigation
  const navigationTabs = useMemo(
    () => navigation.map((item) => item.target),
    [navigation],
  )
  const {
    route,
    navigate: navigateDashboard,
    returnFromReport,
  } = useDashboardNavigation(navigationTabs)
  const activeTab = route.reportId === null ? route.tab : 'report'
  const reportReturnTab = route.tab
  const [sidebarOpen, setSidebarOpen] = useState(false)

  // Close sidebar on resize above mobile breakpoint
  useEffect(() => {
    const handleResize = () => {
      if (window.innerWidth > 768) setSidebarOpen(false)
    }
    window.addEventListener('resize', handleResize)
    return () => window.removeEventListener('resize', handleResize)
  }, [])

  // Logged-in user fallback state
  const [resolvedUser, setResolvedUser] = useState(null)
  const effectiveUser = currentUser || resolvedUser

  // Data State
  const [users, setUsers] = useState([])
  const [assets, setAssets] = useState([])
  const [authRequests, setAuthRequests] = useState([])
  const [scanRuns, setScanRuns] = useState([])
  const reportScan = route.reportId === null
    ? null
    : scanRuns.find((scan) => Number(scan.id) === route.reportId) || null
  const reportReturnLabel =
    navigation.find((item) => item.target === reportReturnTab)?.label || 'Overview'
  const [isLoading, setIsLoading] = useState(true)
  const [hasLoaded, setHasLoaded] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [alert, setAlert] = useState(null)

  // Modals state
  const [userModal, setUserModal] = useState({ isOpen: false, isEdit: false, data: null })
  const [assetModal, setAssetModal] = useState({ isOpen: false, isEdit: false, data: null })
  const [requestAuthModal, setRequestAuthModal] = useState({
    isOpen: false,
    preselectedAssetId: null,
  })
  const [confirmDialog, setConfirmDialog] = useState({
    isOpen: false,
    title: '',
    message: '',
    onConfirm: null,
  })
  const [diagModal, setDiagModal] = useState({
    isOpen: false,
    asset: null,
    mode: 'port_scan',
    openSeq: 0,
  })
  const [activeFullScan, setActiveFullScan] = useState(null)
  const [assetDiagnostics, setAssetDiagnostics] = useState({})

  const showAlert = (message, type = 'success') => {
    setAlert({ message, type })
    setTimeout(() => {
      setAlert(null)
    }, 5000)
  }

  // Data Fetching for manual refreshes and initial load
  const loadData = useCallback(async () => {
    const uid = effectiveUser?.id
    if (!isAdmin && !uid) return

    setIsLoading(true)
    setLoadError('')
    try {
      if (isAdmin) {
        const [usersRes, assetsRes, reqsRes, scansRes] = await Promise.all([
          admin.users(),
          admin.assets(),
          admin.authRequests(),
          admin.scanRuns(),
        ])

        setUsers(usersRes)
        setAssets(assetsRes)
        setAuthRequests(reqsRes)
        setScanRuns(scansRes)
      } else {
        // User Mode: fetch only user's assets, auth requests, and scan runs
        const [assetsRes, reqsRes, scansRes] = await Promise.all([
          user.assets(uid),
          user.authRequests(uid),
          user.scanRuns(uid),
        ])

        setAssets(assetsRes)
        setAuthRequests(reqsRes)
        setScanRuns(scansRes)
      }
      setHasLoaded(true)
    } catch (err) {
      console.error('Failed to load dashboard data:', err)
      setLoadError('Unable to load dashboard data. Check your connection and try again.')
    } finally {
      setIsLoading(false)
    }
  }, [isAdmin, effectiveUser])

  // Initial load
  useEffect(() => {
    const uid = effectiveUser?.id
    if (!isAdmin && !uid) return

    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadData()

    return () => {
      // no-op: loadData is idempotent
    }
  }, [isAdmin, effectiveUser, loadData])

  // Resolve current user from session when not passed as a prop
  useEffect(() => {
    if (currentUser) return

    let isMounted = true
    auth.me()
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

  // --- USER (ACCOUNT) ACTIONS (ADMIN ONLY) ---
  const handleSaveUser = async (formData) => {
    try {
      if (userModal.isEdit && userModal.data) {
        await admin.userEdit(userModal.data.id, formData)
        showAlert(`User ${formData.email} updated successfully.`)
      } else {
        await admin.userCreate(formData)
        showAlert(`User ${formData.email} created successfully.`)
      }
      setUserModal({ isOpen: false, isEdit: false, data: null })
      loadData()
    } catch (err) {
      showAlert(err.message, 'error')
    }
  }

  const handleDeleteUser = (userItem) => {
    setConfirmDialog({
      isOpen: true,
      title: 'Delete Account',
      message: `Are you sure you want to permanently delete user "${userItem.email}" (ID #${userItem.id})? This cannot be undone.`,
      confirmText: 'Delete User',
      confirmVariant: 'danger',
      onConfirm: async () => {
        try {
          await admin.userDelete(userItem.id)
          showAlert(`User "${userItem.email}" was deleted.`)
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
      const payload = {
        ...formData,
        user_id: isAdmin ? formData.user_id || effectiveUser?.id : effectiveUser?.id,
      }

      if (assetModal.isEdit && assetModal.data) {
        const urlFn = isAdmin ? admin.assetEdit : user.assetEdit
        await urlFn(assetModal.data.id, payload)
        showAlert(`Asset "${formData.name}" updated successfully.`)
      } else {
        const urlFn = isAdmin ? admin.assetCreate : user.assetCreate
        await urlFn(payload)
        showAlert(
          formData.asset_type === 'private_page'
            ? `Asset "${formData.name}" created. Request administrator authorization before running private scans.`
            : `Asset "${formData.name}" registered successfully.`,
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
          const urlFn = isAdmin ? admin.assetDelete : user.assetDelete
          await urlFn(asset.id)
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
      const responseData = await admin.authRequestUpdate(request.id, status)
      if (!responseData.ok) throw new Error(responseData.error || 'Failed to update request')
      showAlert(
        status === 'accepted'
          ? `Authorization request #${request.id} accepted.`
          : `Authorization request #${request.id} rejected and removed.`,
      )
      loadData()
    } catch (err) {
      showAlert(err.message, 'error')
    }
  }

  // User: Submit new authorization request
  const handleCreateAuthRequest = async (authData) => {
    try {
      await user.authRequestCreate(authData)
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
          await user.authRequestDelete(request.id)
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
        (r) => r.asset_id === asset.id && r.status === 'accepted',
      )
      if (!isAuthorized) {
        showAlert(
          `Asset "${asset.name}" is a private page and requires administrator approval before diagnostics.`,
          'error',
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
        result?.error ? 'error' : 'success',
      )
    } else if (mode === 'port_scan') {
      const openCount = result?.summary?.open ?? 0
      const totalCount = result?.summary?.total ?? 0
      showAlert(`Port scan finished for "${asset.name}": ${openCount}/${totalCount} open.`)
    } else if (mode === 'host_check') {
      showAlert(
        `Host check for "${asset.name}": ${result?.online ? 'Online' : 'Offline'} (${result?.response_time_ms ?? 0} ms).`,
        result?.online ? 'success' : 'error',
      )
    } else if (mode === 'dns_lookup') {
      const recordCount = Object.values(result?.records || {}).reduce(
        (sum, items) => sum + (Array.isArray(items) ? items.length : 0),
        0,
      )
      showAlert(
        `DNS lookup finished for "${asset.name}": ${recordCount} record(s) found.`,
        result?.error ? 'error' : 'success',
      )
    } else if (mode === 'http_check') {
      showAlert(
        `HTTP check finished for "${asset.name}": ${result?.status_code ?? 'no response'} (${result?.response_time_ms ?? 0} ms).`,
        result?.error ? 'error' : 'success',
      )
    } else if (mode === 'tls_check') {
      showAlert(
        `TLS check finished for "${asset.name}": ${result?.valid ? 'valid certificate' : 'invalid / failed'} (${result?.tls_version || 'unknown TLS'}).`,
        result?.error || result?.valid === false ? 'error' : 'success',
      )
    } else {
      showAlert(
        `Host discovery finished for "${result?.network || asset.name}": ${result?.summary?.discovered ?? 0}/${result?.summary?.scanned_hosts ?? 0} host(s) responded.`,
        result?.error ? 'error' : 'success',
      )
    }

    loadData()
  }

  const openScanReport = (scan) => {
    const scanId = Number(scan?.id)
    if (!Number.isSafeInteger(scanId) || scanId < 1) return
    navigateDashboard(reportReturnTab, { reportId: scanId })
  }

  const closeScanReport = () => {
    returnFromReport(reportReturnTab)
  }

  return (
    <div className={`dashboard-shell ${isAdmin ? 'dashboard-shell-admin' : 'dashboard-shell-user'}`}>
      <button
        className="dashboard-menu-toggle"
        type="button"
        onClick={() => setSidebarOpen((prev) => !prev)}
        aria-label={sidebarOpen ? 'Close navigation' : 'Open navigation'}
        aria-expanded={sidebarOpen}
      >
        {sidebarOpen ? <X size={16} /> : <Menu size={16} />}
      </button>

      <aside
        className={`dashboard-sidebar ${sidebarOpen ? '' : 'dashboard-sidebar-hidden'}`}
        aria-label="Dashboard navigation"
      >
        <div className="dashboard-role">{isAdmin ? 'Admin' : 'User'}</div>
        <nav className="dashboard-navigation" aria-label="Dashboard sections">
          {navigation.map((item) => (
            <button
              className={`dashboard-nav-link ${
                activeTab === item.target || (activeTab === 'report' && reportReturnTab === item.target)
                  ? 'is-active'
                  : ''
              }`}
              type="button"
              onClick={() => {
                navigateDashboard(item.target)
                if (window.innerWidth <= 768) setSidebarOpen(false)
              }}
              key={item.target}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      {sidebarOpen && (
        <div
          className="dashboard-sidebar-overlay is-visible"
          role="button"
          aria-label="Close navigation"
          onClick={() => setSidebarOpen(false)}
          tabIndex={-1}
        />
      )}

      <main
        className="dashboard-content"
        id="overview"
      >
        <header className="dashboard-page-header minimal-page-header">
          <h1>
            {activeTab === 'report'
              ? 'Scan Report'
              : activeTab === 'overview'
              ? 'Overview'
              : activeTab === 'assets'
                ? 'Assets'
                : activeTab === 'scans'
                  ? 'Scans'
                  : activeTab === 'accounts'
                    ? 'Accounts'
                    : activeTab === 'requests'
                      ? 'Requests'
                      : 'Activity'}
          </h1>
          <div className="dashboard-actions-bar">
            <button
              className="dashboard-refresh-btn"
              type="button"
              onClick={loadData}
              disabled={isLoading}
              title="Refresh"
            >
              <RefreshCw size={14} className={isLoading ? 'is-spinning' : ''} />
              {isLoading ? 'Syncing' : 'Refresh'}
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

        {hasLoaded && loadError && (
          <div className="dashboard-load-error" role="alert">
            <div>
              <AlertCircle size={16} aria-hidden="true" />
              <span>{loadError}</span>
            </div>
            <button
              className="action-btn action-btn-outline"
              type="button"
              onClick={loadData}
              disabled={isLoading}
            >
              <RefreshCw size={14} className={isLoading ? 'is-spinning' : ''} />
              Retry
            </button>
          </div>
        )}

        {!hasLoaded ? (
          <DashboardLoadState isLoading={isLoading} error={loadError} onRetry={loadData} />
        ) : (
          <>
            {/* OVERVIEW */}
            {activeTab === 'overview' && (
              <DashboardOverview
                assets={assets}
                authRequests={authRequests}
                scanRuns={scanRuns}
                assetDiagnostics={assetDiagnostics}
                activeScan={activeFullScan}
                userEmail={effectiveUser?.email}
                onAddAsset={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
                onViewRequests={() => navigateDashboard('requests')}
                onViewActivity={() => navigateDashboard('activity')}
                onViewScan={openScanReport}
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
                onViewAuthorizations={() => navigateDashboard('requests')}
              />
            )}

            {/* MAIN CONTENT SECTIONS */}
            <div
              className={activeTab === 'report' ? 'dashboard-report-print-wrapper' : ''}
              style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}
            >
              {activeTab === 'report' && (
                reportScan ? (
                  <ScanReportPage
                    scan={reportScan}
                    assetName={assets.find((asset) => asset.id === reportScan.asset_id)?.name}
                    returnLabel={reportReturnLabel}
                    onBack={closeScanReport}
                  />
                ) : (
                  <div className="dashboard-load-state is-error" role="alert">
                    <div className="dashboard-load-message">
                      <AlertCircle size={18} aria-hidden="true" />
                      <div>
                        <strong>Scan report unavailable</strong>
                        <p>This report could not be found or is not available for your account.</p>
                      </div>
                    </div>
                    <button className="action-btn action-btn-outline" type="button" onClick={closeScanReport}>
                      Back to {reportReturnLabel}
                    </button>
                  </div>
                )
              )}

              {/* Assets Section (Both Admin and User) */}
              {activeTab === 'assets' && (
                <DashboardPanel id="assets" title="Assets" className="dashboard-panel-full">
                  <MemoizedAssetsTable
                    assets={assets}
                    users={isAdmin ? users : (effectiveUser ? [effectiveUser] : [])}
                    authRequests={authRequests}
                    assetDiagnostics={assetDiagnostics}
                    isAdmin={isAdmin}
                    onAdd={() => setAssetModal({ isOpen: true, isEdit: false, data: null })}
                    onEdit={(asset) => setAssetModal({ isOpen: true, isEdit: true, data: asset })}
                    onDelete={handleDeleteAsset}
                    onRunScan={handleOpenDiagnostics}
                    onRequestAuth={
                      !isAdmin
                        ? (asset) => setRequestAuthModal({ isOpen: true, preselectedAssetId: asset.id })
                        : undefined
                    }
                  />
                </DashboardPanel>
              )}

              {/* Accounts Section (Admin Only) */}
              {isAdmin && activeTab === 'accounts' && (
                <DashboardPanel id="accounts" title="Accounts" className="dashboard-panel-full">
                  <MemoizedUsersTable
                    users={users}
                    onAdd={() => setUserModal({ isOpen: true, isEdit: false, data: null })}
                    onEdit={(user) => setUserModal({ isOpen: true, isEdit: true, data: user })}
                    onDelete={handleDeleteUser}
                  />
                </DashboardPanel>
              )}

              {/* Authorization Requests Section */}
              {activeTab === 'requests' && (
                <DashboardPanel id="requests" title="Requests" className="dashboard-panel-full">
                  <MemoizedAuthRequestsTable
                    requests={authRequests}
                    assets={assets}
                    isAdmin={isAdmin}
                    onAccept={(req) => handleUpdateAuthRequest(req, 'accepted')}
                    onReject={(req) => handleUpdateAuthRequest(req, 'rejected')}
                    onDelete={handleDeleteAuthRequest}
                    onRequestAuth={
                      !isAdmin
                        ? () => setRequestAuthModal({ isOpen: true, preselectedAssetId: null })
                        : undefined
                    }
                  />
                </DashboardPanel>
              )}

              {/* Scan Runs / Activity Section */}
              {activeTab === 'activity' && (
                <DashboardPanel id="activity" title="Activity" className="dashboard-panel-full">
                  <MemoizedScanRunsTable
                    scanRuns={scanRuns}
                    assets={assets}
                    isAdmin={isAdmin}
                    onViewDetails={openScanReport}
                    onNewScan={() => navigateDashboard('scans')}
                  />
                </DashboardPanel>
              )}
            </div>
          </>
        )}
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
