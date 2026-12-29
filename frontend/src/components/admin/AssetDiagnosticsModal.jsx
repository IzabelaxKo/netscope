import { useEffect, useId, useRef, useState } from 'react'
import {
  X,
  Radar,
  Activity,
  Globe,
  Layers,
  Link,
  Lock,
  Network,
  Loader2,
  CheckCircle2,
  AlertCircle,
  Clock,
  Wifi,
  WifiOff,
  Play,
  Copy,
  Check,
  Download,
} from 'lucide-react'
import {
  parsePortsInput,
  runAssetDnsLookup,
  runAssetFullScan,
  runAssetHostCheck,
  runAssetHostDiscovery,
  runAssetHttpCheck,
  runAssetPortScan,
  runAssetTlsCheck,
  createAssetScanSchedule,
  deleteScanSchedule,
  listAssetScanSchedules,
  runScanSchedule,
  updateScanSchedule,
} from '../../api/diagnostics.js'
import { formatScanResults } from '../../utils/scanReport.js'
import { getScanModeStatus } from '../../utils/scanModeStatus.js'
import ModalDialog from './ModalDialog.jsx'

const PORT_PRESETS = [
  { label: 'Web', ports: '80, 443, 8080, 8443' },
  { label: 'Core Services', ports: '21, 22, 25, 53, 80, 110, 443, 3306, 5432' },
  { label: 'Local Dev', ports: '3000, 5000, 5173, 8000, 8080' },
]

const HOST_PROBE_PRESETS = [
  { label: 'Web + SSH', ports: '22, 80, 443, 8080' },
  { label: 'Web Only', ports: '80, 443' },
  { label: 'Local App', ports: '5000, 5173, 8000' },
]

const SCAN_MODES = [
  {
    id: 'full_scan',
    label: 'Full Scan',
    description: 'Run a selected set of diagnostics together.',
    icon: Layers,
  },
  {
    id: 'port_scan',
    label: 'Port Scanner',
    description: 'Check explicit TCP ports for reachable services.',
    icon: Radar,
  },
  {
    id: 'host_check',
    label: 'Host Checker',
    description: 'Check host reachability and response time.',
    icon: Activity,
  },
  {
    id: 'dns_lookup',
    label: 'DNS Lookup',
    description: 'Inspect available DNS records for this target.',
    icon: Globe,
  },
  {
    id: 'http_check',
    label: 'HTTP Checker',
    description: 'Review HTTP status, redirects, response time, and headers.',
    icon: Link,
  },
  {
    id: 'tls_check',
    label: 'TLS Checker',
    description: 'Inspect certificate validity and expiration.',
    icon: Lock,
  },
  {
    id: 'host_discovery',
    label: 'Host Discovery',
    description: 'Discover hosts on an approved local IPv4 network.',
    icon: Network,
  },
]

const FULL_SCAN_PROFILES = [
  {
    id: 'quick',
    name: 'Quick',
    description: 'Reachability + TCP ports',
    moduleCount: 2,
  },
  {
    id: 'web',
    name: 'Web',
    description: 'Quick + DNS, HTTP, and TLS',
    moduleCount: 5,
  },
  {
    id: 'deep',
    name: 'Deep',
    description: 'All six checks, including PTR',
    moduleCount: 6,
  },
]

const FULL_SCAN_MODULES = [
  ['host_check', 'Host reachability'],
  ['port_scan', 'TCP ports'],
  ['dns_lookup', 'DNS records'],
  ['ptr_lookup', 'Reverse DNS (PTR)'],
  ['http_check', 'HTTP response'],
  ['tls_check', 'TLS certificate'],
]

function getPortBadgeClass(state) {
  if (state === 'open') return 'badge-green'
  if (state === 'closed') return 'badge-red'
  return 'badge-yellow'
}

function getDefaultDiscoveryNetwork(target) {
  const cleaned = typeof target === 'string' ? target.trim() : ''
  if (!cleaned) return ''
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(cleaned)) return cleaned
  return ''
}

function ScanReportActions({ asset, results, scanType }) {
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const [fallbackTimestamp] = useState(() => new Date().toISOString())
  const timestamp = typeof results.scanned_at === 'string' && results.scanned_at
    ? results.scanned_at
    : fallbackTimestamp
  const report = formatScanResults({
    asset_id: results.asset_id ?? asset.id,
    status: results.error ? 'failed' : 'completed',
    created_at: timestamp,
    completed_at: timestamp,
    results_json: {
      ...results,
      scan_type: results.scan_type || scanType,
      asset_id: results.asset_id ?? asset.id,
      asset_name: results.asset_name || asset.name,
      asset_type: results.asset_type || asset.asset_type,
      raw_target: results.raw_target || asset.target,
    },
  })
  const fileName = `netscope-${asset.name}-${scanType}-${timestamp.slice(0, 10)}`
    .replace(/[^a-z0-9._-]+/gi, '-')
    .replace(/^-+|-+$/g, '')

  const handleCopy = async () => {
    setError('')
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(report)
      } else {
        const textarea = document.createElement('textarea')
        textarea.value = report
        textarea.setAttribute('readonly', '')
        textarea.style.position = 'fixed'
        textarea.style.opacity = '0'
        document.body.appendChild(textarea)
        let copiedSuccessfully
        try {
          textarea.select()
          copiedSuccessfully = document.execCommand('copy')
        } finally {
          document.body.removeChild(textarea)
        }
        if (!copiedSuccessfully) throw new Error('Clipboard copy is not available.')
      }
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch (copyError) {
      setError(copyError instanceof Error ? copyError.message : 'Could not copy report.')
    }
  }

  const handleDownload = () => {
    setError('')
    try {
      const blob = new Blob([report], { type: 'text/plain;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `${fileName || 'netscope-scan'}.txt`
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (downloadError) {
      setError(downloadError instanceof Error ? downloadError.message : 'Could not download report.')
    }
  }

  return (
    <div className="diag-report-actions">
      <span>Detailed scan report · TXT</span>
      <div>
        <button className="action-btn action-btn-outline" type="button" onClick={handleCopy}>
          {copied ? <Check size={13} /> : <Copy size={13} />}
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button className="action-btn action-btn-outline" type="button" onClick={handleDownload}>
          <Download size={13} />
          Download TXT
        </button>
      </div>
      {error && <span className="diag-report-error" role="alert">{error}</span>}
    </div>
  )
}

export default function AssetDiagnosticsModal({
  isOpen,
  asset,
  initialMode = 'port_scan',
  initialResults = null,
  onClose,
  onScanComplete,
  onFullScanStateChange,
}) {
  const titleId = useId()
  const assetId = asset?.id
  const [mode, setMode] = useState(initialMode)
  const [closeConfirmationOpen, setCloseConfirmationOpen] = useState(false)
  const closeButtonRef = useRef(null)
  const keepOpenButtonRef = useRef(null)

  // Port scanner inputs & state
  const [portInput, setPortInput] = useState('22, 80, 443, 8080')
  const [portTimeout, setPortTimeout] = useState('1.0')
  const [maxWorkers, setMaxWorkers] = useState('20')
  const [isScanningPorts, setIsScanningPorts] = useState(false)
  const [portError, setPortError] = useState('')
  const [portResult, setPortResult] = useState(initialResults?.portScan || null)

  // Host checker inputs & state
  const [probePortsInput, setProbePortsInput] = useState('80, 443, 22, 8080')
  const [hostTimeout, setHostTimeout] = useState('2.0')
  const [isCheckingHost, setIsCheckingHost] = useState(false)
  const [hostError, setHostError] = useState('')
  const [hostResult, setHostResult] = useState(initialResults?.hostCheck || null)

  // DNS lookup inputs & state
  const [dnsTimeout, setDnsTimeout] = useState('3.0')
  const [isLookingUpDns, setIsLookingUpDns] = useState(false)
  const [dnsError, setDnsError] = useState('')
  const [dnsResult, setDnsResult] = useState(initialResults?.dnsLookup || null)

  // HTTP check inputs & state
  const [httpUrl, setHttpUrl] = useState(asset?.target || '')
  const [httpTimeout, setHttpTimeout] = useState('5.0')
  const [isCheckingHttp, setIsCheckingHttp] = useState(false)
  const [httpError, setHttpError] = useState('')
  const [httpResult, setHttpResult] = useState(initialResults?.httpCheck || null)

  // TLS check inputs & state
  const [tlsPort, setTlsPort] = useState('443')
  const [tlsTimeout, setTlsTimeout] = useState('5.0')
  const [isCheckingTls, setIsCheckingTls] = useState(false)
  const [tlsError, setTlsError] = useState('')
  const [tlsResult, setTlsResult] = useState(initialResults?.tlsCheck || null)

  // Host discovery inputs & state
  const [discoveryNetwork, setDiscoveryNetwork] = useState(
    getDefaultDiscoveryNetwork(asset?.target)
  )
  const [discoveryTimeout, setDiscoveryTimeout] = useState('2.0')
  const [isDiscoveringHosts, setIsDiscoveringHosts] = useState(false)
  const [discoveryError, setDiscoveryError] = useState('')
  const [discoveryResult, setDiscoveryResult] = useState(
    initialResults?.hostDiscovery || null
  )

  // Full scan inputs & state
  const [fullPorts, setFullPorts] = useState('22, 80, 443, 8080')
  const [fullProbePorts, setFullProbePorts] = useState('80, 443, 22, 8080')
  const [fullTlsPort, setFullTlsPort] = useState('443')
  const [fullUrl, setFullUrl] = useState(asset?.target || '')
  const [fullTimeout, setFullTimeout] = useState('3.0')
  const [fullWorkers, setFullWorkers] = useState('20')
  const [fullProfile, setFullProfile] = useState('')
  const [fullModules, setFullModules] = useState([
    'host_check',
    'port_scan',
    'dns_lookup',
    'ptr_lookup',
    'http_check',
    'tls_check',
  ])
  const [isRunningFullScan, setIsRunningFullScan] = useState(false)
  const [fullScanError, setFullScanError] = useState('')
  const [fullScanResult, setFullScanResult] = useState(
    initialResults?.fullScan || null
  )
  const [schedules, setSchedules] = useState([])
  const [scheduleName, setScheduleName] = useState('Daily full scan')
  const [scheduleInterval, setScheduleInterval] = useState('1440')
  const [scheduleError, setScheduleError] = useState('')
  const [scheduleBusy, setScheduleBusy] = useState(false)

  useEffect(() => {
    if (closeConfirmationOpen && isOpen) keepOpenButtonRef.current?.focus()
  }, [closeConfirmationOpen, isOpen])

  useEffect(() => {
    if (!isOpen || assetId == null) return
    let cancelled = false
    listAssetScanSchedules(assetId)
      .then((items) => {
        if (!cancelled) setSchedules(items)
      })
      .catch((err) => {
        if (!cancelled) setScheduleError(err instanceof Error ? err.message : 'Could not load schedules.')
      })
    return () => {
      cancelled = true
    }
  }, [isOpen, assetId])

  if (!isOpen || !asset) return null

  const handleRunPortScan = async (e) => {
    e.preventDefault()
    setPortError('')

    const { ports, error: portsValidationError } = parsePortsInput(portInput)
    if (portsValidationError) {
      setPortError(portsValidationError)
      return
    }

    const parsedTimeout = Number(portTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setPortError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    const parsedWorkers = Number(maxWorkers)
    if (!Number.isInteger(parsedWorkers) || parsedWorkers < 1 || parsedWorkers > 20) {
      setPortError('Max workers must be a whole number between 1 and 20.')
      return
    }

    setIsScanningPorts(true)
    try {
      const response = await runAssetPortScan(asset.id, {
        ports,
        timeout: parsedTimeout,
        maxWorkers: parsedWorkers,
      })
      setPortResult(response.result)
      onScanComplete?.(asset, 'port_scan', response.result)
    } catch (err) {
      setPortError(err instanceof Error ? err.message : 'Port scan failed.')
    } finally {
      setIsScanningPorts(false)
    }
  }

  const handleRunHostCheck = async (e) => {
    e.preventDefault()
    setHostError('')

    const { ports, error: portsValidationError } = parsePortsInput(probePortsInput)
    if (portsValidationError) {
      setHostError(portsValidationError)
      return
    }

    const parsedTimeout = Number(hostTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setHostError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    setIsCheckingHost(true)
    try {
      const response = await runAssetHostCheck(asset.id, {
        ports,
        timeout: parsedTimeout,
      })
      setHostResult(response.result)
      onScanComplete?.(asset, 'host_check', response.result)
    } catch (err) {
      setHostError(err instanceof Error ? err.message : 'Host availability check failed.')
    } finally {
      setIsCheckingHost(false)
    }
  }

  const handleRunDnsLookup = async (e) => {
    e.preventDefault()
    setDnsError('')

    const parsedTimeout = Number(dnsTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setDnsError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    setIsLookingUpDns(true)
    try {
      const response = await runAssetDnsLookup(asset.id, {
        timeout: parsedTimeout,
      })
      setDnsResult(response.result)
      onScanComplete?.(asset, 'dns_lookup', response.result)
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : 'DNS lookup failed.')
    } finally {
      setIsLookingUpDns(false)
    }
  }

  const handleRunHttpCheck = async (e) => {
    e.preventDefault()
    setHttpError('')

    const normalizedUrl = httpUrl.trim()
    if (!normalizedUrl) {
      setHttpError('Enter a URL or hostname to check.')
      return
    }

    const parsedTimeout = Number(httpTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setHttpError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    setIsCheckingHttp(true)
    try {
      const response = await runAssetHttpCheck(asset.id, {
        url: normalizedUrl,
        timeout: parsedTimeout,
      })
      setHttpResult(response.result)
      onScanComplete?.(asset, 'http_check', response.result)
    } catch (err) {
      setHttpError(err instanceof Error ? err.message : 'HTTP check failed.')
    } finally {
      setIsCheckingHttp(false)
    }
  }

  const handleRunTlsCheck = async (e) => {
    e.preventDefault()
    setTlsError('')

    const parsedPort = Number(tlsPort)
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setTlsError('Port must be a whole number between 1 and 65535.')
      return
    }

    const parsedTimeout = Number(tlsTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setTlsError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    setIsCheckingTls(true)
    try {
      const response = await runAssetTlsCheck(asset.id, {
        port: parsedPort,
        timeout: parsedTimeout,
      })
      setTlsResult(response.result)
      onScanComplete?.(asset, 'tls_check', response.result)
    } catch (err) {
      setTlsError(err instanceof Error ? err.message : 'TLS check failed.')
    } finally {
      setIsCheckingTls(false)
    }
  }

  const handleRunHostDiscovery = async (e) => {
    e.preventDefault()
    setDiscoveryError('')

    const normalizedNetwork = discoveryNetwork.trim()
    if (normalizedNetwork && !normalizedNetwork.includes('/')) {
      setDiscoveryError('Network must include a CIDR prefix length (e.g. 192.168.1.0/24).')
      return
    }

    const parsedTimeout = Number(discoveryTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setDiscoveryError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    setIsDiscoveringHosts(true)
    try {
      const response = await runAssetHostDiscovery(asset.id, {
        network: normalizedNetwork || undefined,
        timeout: parsedTimeout,
      })
      setDiscoveryResult(response.result)
      onScanComplete?.(asset, 'host_discovery', response.result)
    } catch (err) {
      setDiscoveryError(err instanceof Error ? err.message : 'Host discovery failed.')
    } finally {
      setIsDiscoveringHosts(false)
    }
  }

  const handleRunFullScan = async (e) => {
    e.preventDefault()
    setFullScanError('')

    if (!fullProfile && fullModules.length === 0) {
      setFullScanError('Select at least one full-scan module.')
      return
    }

    const { ports, error: portsValidationError } = parsePortsInput(fullPorts)
    if (portsValidationError) {
      setFullScanError(portsValidationError)
      return
    }

    const { ports: probePorts, error: probeValidationError } = parsePortsInput(fullProbePorts)
    if (probeValidationError) {
      setFullScanError(probeValidationError)
      return
    }

    const parsedTlsPort = Number(fullTlsPort)
    if (!Number.isInteger(parsedTlsPort) || parsedTlsPort < 1 || parsedTlsPort > 65535) {
      setFullScanError('TLS port must be a whole number between 1 and 65535.')
      return
    }

    const parsedTimeout = Number(fullTimeout)
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setFullScanError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }

    const parsedWorkers = Number(fullWorkers)
    if (!Number.isInteger(parsedWorkers) || parsedWorkers < 1 || parsedWorkers > 20) {
      setFullScanError('Max workers must be a whole number between 1 and 20.')
      return
    }

    setIsRunningFullScan(true)
    onFullScanStateChange?.(asset, true)
    try {
      const response = await runAssetFullScan(asset.id, {
        ports,
        probePorts,
        tlsPort: parsedTlsPort,
        url: fullUrl.trim() || undefined,
        timeout: parsedTimeout,
        maxWorkers: parsedWorkers,
        profile: fullProfile || undefined,
        modules: fullProfile ? undefined : fullModules,
      })
      setFullScanResult(response.result)
      onScanComplete?.(asset, 'full_scan', response.result)
    } catch (err) {
      setFullScanError(err instanceof Error ? err.message : 'Full scan failed.')
    } finally {
      setIsRunningFullScan(false)
      onFullScanStateChange?.(asset, false)
    }
  }

  const handleCreateSchedule = async (e) => {
    if (e?.preventDefault) e.preventDefault()
    setScheduleError('')
    if (!scheduleName.trim()) {
      setScheduleError('Enter a schedule name.')
      return
    }
    const interval = Number(scheduleInterval)
    if (!Number.isInteger(interval) || interval < 1 || interval > 43200) {
      setScheduleError('Interval must be between 1 and 43,200 minutes.')
      return
    }
    const { ports, error: portsError } = parsePortsInput(fullPorts)
    const { ports: probePorts, error: probePortsError } = parsePortsInput(fullProbePorts)
    if (portsError || probePortsError) {
      setScheduleError(portsError || probePortsError)
      return
    }
    const parsedTlsPort = Number(fullTlsPort)
    const parsedTimeout = Number(fullTimeout)
    const parsedWorkers = Number(fullWorkers)
    if (!Number.isInteger(parsedTlsPort) || parsedTlsPort < 1 || parsedTlsPort > 65535) {
      setScheduleError('TLS port must be a whole number between 1 and 65535.')
      return
    }
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0.1 || parsedTimeout > 5.0) {
      setScheduleError('Timeout must be between 0.1 and 5.0 seconds.')
      return
    }
    if (!Number.isInteger(parsedWorkers) || parsedWorkers < 1 || parsedWorkers > 20) {
      setScheduleError('Max workers must be a whole number between 1 and 20.')
      return
    }
    setScheduleBusy(true)
    try {
      const schedule = await createAssetScanSchedule(asset.id, {
        name: scheduleName.trim(),
        scan_type: 'full_scan',
        interval_minutes: interval,
        enabled: true,
        config: {
          profile: fullProfile || undefined,
          modules: fullProfile ? undefined : fullModules,
          ports,
          probe_ports: probePorts,
          tls_port: parsedTlsPort,
          url: fullUrl.trim() || undefined,
          timeout: parsedTimeout,
          max_workers: parsedWorkers,
        },
      })
      setSchedules((current) => [schedule, ...current])
    } catch (err) {
      setScheduleError(err instanceof Error ? err.message : 'Could not create schedule.')
    } finally {
      setScheduleBusy(false)
    }
  }

  const handleScheduleUpdate = async (scheduleId, payload) => {
    setScheduleError('')
    setScheduleBusy(true)
    try {
      const schedule = await updateScanSchedule(scheduleId, payload)
      setSchedules((current) => current.map((item) => (item.id === schedule.id ? schedule : item)))
    } catch (err) {
      setScheduleError(err instanceof Error ? err.message : 'Could not update schedule.')
    } finally {
      setScheduleBusy(false)
    }
  }

  const handleScheduleRun = async (scheduleId) => {
    setScheduleError('')
    setScheduleBusy(true)
    try {
      const response = await runScanSchedule(scheduleId)
      setSchedules((current) => current.map((item) => (item.id === response.schedule.id ? response.schedule : item)))
    } catch (err) {
      setScheduleError(err instanceof Error ? err.message : 'Could not run schedule.')
    } finally {
      setScheduleBusy(false)
    }
  }

  const handleScheduleDelete = async (scheduleId) => {
    setScheduleError('')
    setScheduleBusy(true)
    try {
      await deleteScanSchedule(scheduleId)
      setSchedules((current) => current.filter((item) => item.id !== scheduleId))
    } catch (err) {
      setScheduleError(err instanceof Error ? err.message : 'Could not delete schedule.')
    } finally {
      setScheduleBusy(false)
    }
  }

  const isBusy =
    isScanningPorts ||
    isCheckingHost ||
    isLookingUpDns ||
    isCheckingHttp ||
    isCheckingTls ||
    isDiscoveringHosts ||
    isRunningFullScan ||
    scheduleBusy

  const closeDialog = () => {
    setCloseConfirmationOpen(false)
    onClose()
  }

  const keepOpen = () => {
    setCloseConfirmationOpen(false)
    closeButtonRef.current?.focus()
  }

  const requestClose = () => {
    if (isBusy) {
      if (closeConfirmationOpen) {
        setCloseConfirmationOpen(false)
        closeButtonRef.current?.focus()
      } else {
        setCloseConfirmationOpen(true)
      }
      return
    }

    closeDialog()
  }
  const activeMode = SCAN_MODES.find((scanMode) => scanMode.id === mode) || SCAN_MODES[0]
  const selectedProfile = FULL_SCAN_PROFILES.find((profile) => profile.id === fullProfile)
  const modeRunStates = {
    full_scan: { result: fullScanResult, error: fullScanError, isRunning: isRunningFullScan },
    port_scan: { result: portResult, error: portError, isRunning: isScanningPorts },
    host_check: { result: hostResult, error: hostError, isRunning: isCheckingHost },
    dns_lookup: { result: dnsResult, error: dnsError, isRunning: isLookingUpDns },
    http_check: { result: httpResult, error: httpError, isRunning: isCheckingHttp },
    tls_check: { result: tlsResult, error: tlsError, isRunning: isCheckingTls },
    host_discovery: {
      result: discoveryResult,
      error: discoveryError,
      isRunning: isDiscoveringHosts,
    },
  }

  return (
    <ModalDialog
      titleId={titleId}
      descriptionId={closeConfirmationOpen ? `${titleId}-close-warning` : undefined}
      onClose={requestClose}
      closeOnBackdrop
      busy={isBusy}
      contentClassName="modal-content-wide diag-modal"
    >
      <div className="modal-header diag-modal-header">
        <div>
          <h3 id={titleId}>{asset.name}</h3>
          <span className="table-cell-mono diag-asset-target">{asset.target}</span>
        </div>
        <button
          ref={closeButtonRef}
          className="modal-close-btn"
          type="button"
          onClick={requestClose}
          aria-label="Close diagnostics modal"
        >
          <X size={18} />
        </button>
      </div>

      {closeConfirmationOpen && (
        <div className="diag-close-confirm">
          <p id={`${titleId}-close-warning`} role="status" aria-live="assertive" aria-atomic="true">
            {isBusy
              ? 'A scan or schedule action is still running. Closing this window will not stop it; it will continue in the background.'
              : 'The diagnostic has finished. Close this window?'}
          </p>
          <div className="diag-close-actions">
            <button
              ref={keepOpenButtonRef}
              className="action-btn action-btn-outline"
              type="button"
              onClick={keepOpen}
            >
              Keep open
            </button>
            <button className="action-btn action-btn-danger" type="button" onClick={closeDialog}>
              {isBusy ? 'Close anyway' : 'Close window'}
            </button>
          </div>
        </div>
      )}

      <div className="diag-workspace">
        <nav className="diag-mode-sidebar" aria-label="Scan types">
          <p className="diag-mode-nav-label">Choose a diagnostic</p>
          <div className="diag-mode-tabs" role="group" aria-label="Diagnostic tools">
            {SCAN_MODES.map((scanMode) => {
              const Icon = scanMode.icon
              const status = getScanModeStatus(scanMode.id, modeRunStates[scanMode.id])
              return (
                <button
                  key={scanMode.id}
                  type="button"
                  aria-pressed={mode === scanMode.id}
                  aria-label={
                    status.state === 'idle'
                      ? scanMode.label
                      : `${scanMode.label}: ${status.summary || status.label}`
                  }
                  className={`diag-mode-tab ${mode === scanMode.id ? 'is-active' : ''}`}
                  onClick={() => setMode(scanMode.id)}
                  disabled={scheduleBusy}
                >
                  <Icon size={16} aria-hidden="true" />
                  <span className="diag-mode-tab-copy">
                    <span className="diag-mode-tab-label">{scanMode.label}</span>
                    {status.state !== 'idle' && (
                      <span className={`diag-mode-status is-${status.state}`}>
                        <span className="diag-mode-status-dot" aria-hidden="true" />
                        <span>{status.summary || status.label}</span>
                      </span>
                    )}
                  </span>
                </button>
              )
            })}
          </div>
          <p className="diag-mode-sidebar-note">
            Results are saved to this asset&apos;s scan history.
          </p>
        </nav>

        <section className="diag-workspace-main" aria-label={`${activeMode.label} controls`}>
          <div className="diag-context-heading">
            <div>
              <span className="dashboard-eyebrow">Asset diagnostics</span>
              <h4>{activeMode.label}</h4>
              <p>{activeMode.description}</p>
            </div>
            {isBusy && (
              <span className="diag-running-indicator" role="status" aria-live="polite">
                <Loader2 size={14} className="is-spinning" />
                Working
              </span>
            )}
          </div>

          <div className={`diag-progress-track ${isBusy ? 'is-active' : ''}`} aria-hidden={!isBusy}>
            <div className="diag-progress-bar" />
          </div>

          {mode === 'full_scan' ? (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunFullScan}>
            {fullScanError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {fullScanError}
                </span>
              </div>
            )}

            <section className="diag-profile-picker" aria-labelledby="diag-profile-title">
              <div className="diag-profile-picker-heading">
                <div>
                  <h5 id="diag-profile-title">Choose scan coverage</h5>
                  <p>Select a preset or choose the checks yourself.</p>
                </div>
                <span className="diag-profile-selected-count">
                  {selectedProfile
                    ? `${selectedProfile.moduleCount} checks`
                    : `${fullModules.length} selected`}
                </span>
              </div>

              <div className="diag-profile-grid">
                {FULL_SCAN_PROFILES.map((profile) => (
                  <button
                    key={profile.id}
                    className={`diag-profile-option ${fullProfile === profile.id ? 'is-selected' : ''}`}
                    type="button"
                    aria-pressed={fullProfile === profile.id}
                    onClick={() => {
                      setFullProfile(profile.id)
                      setFullScanError('')
                    }}
                    disabled={isRunningFullScan}
                  >
                    <strong>{profile.name}</strong>
                    <span>{profile.description}</span>
                  </button>
                ))}
                <button
                  className={`diag-profile-option ${!fullProfile ? 'is-selected' : ''}`}
                  type="button"
                  aria-pressed={!fullProfile}
                  onClick={() => {
                    setFullProfile('')
                    setFullScanError('')
                  }}
                  disabled={isRunningFullScan}
                >
                  <strong>Custom</strong>
                  <span>Pick individual checks</span>
                </button>
              </div>

              {!fullProfile && (
                <fieldset className="diag-module-picker">
                  <legend>Checks to include</legend>
                  <div className="diag-module-grid">
                    {FULL_SCAN_MODULES.map(([moduleName, label]) => (
                      <label key={moduleName} className="diag-module-option">
                        <input
                          type="checkbox"
                          checked={fullModules.includes(moduleName)}
                          disabled={isRunningFullScan}
                          onChange={(event) => {
                            setFullModules((current) => {
                              if (event.target.checked) return [...current, moduleName]
                              return current.filter((name) => name !== moduleName)
                            })
                            setFullScanError('')
                          }}
                        />
                        <span>{label}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>
              )}
            </section>

            <details className="diag-options">
              <summary>Schedules</summary>
              <div className="diag-options-body">
                {scheduleError && (
                  <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                    {scheduleError}
                  </div>
                )}
                <div className="diag-form-row">
                  <div className="modal-form-group">
                    <label htmlFor="diag-schedule-name">Schedule Name</label>
                    <input
                      id="diag-schedule-name"
                      type="text"
                      value={scheduleName}
                      onChange={(e) => setScheduleName(e.target.value)}
                      disabled={scheduleBusy}
                      maxLength="120"
                      required
                    />
                  </div>
                  <div className="modal-form-group">
                    <label htmlFor="diag-schedule-interval">Every (minutes)</label>
                    <input
                      id="diag-schedule-interval"
                      className="diag-mono-input"
                      type="number"
                      min="1"
                      max="43200"
                      value={scheduleInterval}
                      onChange={(e) => setScheduleInterval(e.target.value)}
                      disabled={scheduleBusy}
                      required
                    />
                  </div>
                  <button
                    className="action-btn action-btn-primary"
                    type="button"
                    onClick={() => handleCreateSchedule()}
                    disabled={scheduleBusy}
                  >
                    Add schedule
                  </button>
                </div>

                {schedules.length === 0 ? (
                  <p className="diag-help-text">No recurring scans configured for this asset.</p>
                ) : (
                  <div style={{ display: 'grid', gap: '8px' }}>
                    {schedules.map((schedule) => (
                      <div
                        key={schedule.id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '10px',
                          border: '1px solid var(--border)',
                          borderRadius: '8px',
                          padding: '8px',
                        }}
                      >
                        <div>
                          <strong>{schedule.name}</strong>
                          <div style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }}>
                            Every {schedule.interval_minutes} min · {schedule.enabled ? 'Enabled' : 'Paused'}
                            {schedule.last_status ? ` · ${schedule.last_status}` : ''}
                          </div>
                        </div>
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          <button
                            className="action-btn action-btn-outline"
                            type="button"
                            disabled={scheduleBusy}
                            onClick={() => handleScheduleUpdate(schedule.id, { enabled: !schedule.enabled })}
                          >
                            {schedule.enabled ? 'Pause' : 'Enable'}
                          </button>
                          <button
                            className="action-btn action-btn-outline"
                            type="button"
                            disabled={scheduleBusy}
                            onClick={() => handleScheduleRun(schedule.id)}
                          >
                            Run now
                          </button>
                          <button
                            className="action-btn action-btn-outline"
                            type="button"
                            disabled={scheduleBusy}
                            onClick={() => handleScheduleDelete(schedule.id)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </details>

            <details className="diag-options">
              <summary>Advanced options</summary>
              <div className="diag-options-body">
                <div className="diag-form-row">
                  <div className="modal-form-group">
                    <label htmlFor="diag-full-ports">Ports</label>
                    <input
                      id="diag-full-ports"
                      className="diag-mono-input"
                      type="text"
                      value={fullPorts}
                      onChange={(e) => {
                        setFullPorts(e.target.value)
                        setFullScanError('')
                      }}
                      disabled={isRunningFullScan}
                      required
                    />
                  </div>
                  <div className="modal-form-group">
                    <label htmlFor="diag-full-probe-ports">Probe Ports</label>
                    <input
                      id="diag-full-probe-ports"
                      className="diag-mono-input"
                      type="text"
                      value={fullProbePorts}
                      onChange={(e) => {
                        setFullProbePorts(e.target.value)
                        setFullScanError('')
                      }}
                      disabled={isRunningFullScan}
                      required
                    />
                  </div>
                </div>

                <div className="diag-form-row">
                  <div className="modal-form-group">
                    <label htmlFor="diag-full-url">URL Override</label>
                    <input
                      id="diag-full-url"
                      className="diag-mono-input"
                      type="text"
                      value={fullUrl}
                      onChange={(e) => {
                        setFullUrl(e.target.value)
                        setFullScanError('')
                      }}
                      placeholder="https://example.com"
                      disabled={isRunningFullScan}
                    />
                  </div>
                </div>

                <div className="diag-form-row">
                  <div className="modal-form-group">
                    <label htmlFor="diag-full-tls-port">TLS Port</label>
                    <input
                      id="diag-full-tls-port"
                      className="diag-mono-input"
                      type="number"
                      min="1"
                      max="65535"
                      value={fullTlsPort}
                      onChange={(e) => {
                        setFullTlsPort(e.target.value)
                        setFullScanError('')
                      }}
                      disabled={isRunningFullScan}
                      required
                    />
                  </div>
                  <div className="modal-form-group">
                    <label htmlFor="diag-full-timeout">Timeout (s)</label>
                    <input
                      id="diag-full-timeout"
                      className="diag-mono-input"
                      type="number"
                      step="0.1"
                      min="0.1"
                      max="5.0"
                      value={fullTimeout}
                      onChange={(e) => {
                        setFullTimeout(e.target.value)
                        setFullScanError('')
                      }}
                      disabled={isRunningFullScan}
                      required
                    />
                  </div>
                  <div className="modal-form-group">
                    <label htmlFor="diag-full-workers">Workers</label>
                    <input
                      id="diag-full-workers"
                      className="diag-mono-input"
                      type="number"
                      min="1"
                      max="20"
                      value={fullWorkers}
                      onChange={(e) => {
                        setFullWorkers(e.target.value)
                        setFullScanError('')
                      }}
                      disabled={isRunningFullScan}
                      required
                    />
                  </div>
                </div>
              </div>
            </details>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isRunningFullScan}
              >
                {isRunningFullScan ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Running full scan...
                  </>
                ) : (
                  <>
                    <Layers size={14} />
                    Run Full Scan
                  </>
                )}
              </button>
            </div>
          </form>

          {fullScanResult && (
            <div className="diag-results-section diag-row-enter" aria-live="polite">
              {fullScanResult.error && (
                <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                    <AlertCircle size={15} />
                    {fullScanResult.error}
                  </span>
                </div>
              )}

              <div className="diag-kpi-strip">
                <div className="diag-kpi-item">
                  <span>Completed</span>
                  <strong className="diag-text-green">{fullScanResult.summary?.completed ?? 0}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Failed</span>
                  <strong className="diag-text-red">{fullScanResult.summary?.failed ?? 0}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Skipped</span>
                  <strong className="diag-text-yellow">{fullScanResult.summary?.skipped ?? 0}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Duration</span>
                  <strong className="table-cell-mono">{fullScanResult.total_duration_ms ?? '—'} ms</strong>
                </div>
              </div>

              <ScanReportActions asset={asset} results={fullScanResult} scanType="full_scan" />

              <div className="dashboard-table-container diag-results-table-wrap">
                <table className="dashboard-table diag-results-table">
                  <thead>
                    <tr>
                      <th>Module</th>
                      <th>Status</th>
                      <th>Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(() => {
                      const modules = fullScanResult.modules || {}
                      const rows = [
                        {
                          key: 'host_check',
                          label: 'Host Checker',
                          summary: (m) => `${m.status || (m.online ? 'Online' : 'Offline')} (${m.response_time_ms ?? 0} ms)`,
                        },
                        {
                          key: 'port_scan',
                          label: 'Port Scanner',
                          summary: (m) => `Open ${m.summary?.open ?? 0}, Closed ${m.summary?.closed ?? 0}, Unknown ${m.summary?.unknown ?? 0}`,
                        },
                        {
                          key: 'dns_lookup',
                          label: 'DNS Lookup',
                          summary: (m) => {
                            const total = Object.values(m.records || {}).reduce(
                              (sum, arr) => sum + (Array.isArray(arr) ? arr.length : 0),
                              0
                            )
                            return `${total} record(s) for ${m.domain || '—'}`
                          },
                        },
                        {
                          key: 'ptr_lookup',
                          label: 'Reverse DNS (PTR)',
                          summary: (m) =>
                            Array.isArray(m.hostnames) && m.hostnames.length
                              ? m.hostnames.join(', ')
                              : `No PTR for ${m.ip || '—'}`,
                        },
                        {
                          key: 'http_check',
                          label: 'HTTP Checker',
                          summary: (m) => `HTTP ${m.status_code ?? '—'} (${m.response_time_ms ?? 0} ms) · ${m.final_url || m.url || ''}`,
                        },
                        {
                          key: 'tls_check',
                          label: 'TLS Checker',
                          summary: (m) =>
                            `${m.valid ? 'Valid' : 'Invalid'} · ${m.tls_version || '—'}${m.days_until_expiry != null ? ` · ${m.days_until_expiry}d left` : ''}`,
                        },
                      ]

                      return rows.map((row) => {
                        const mod = modules[row.key]
                        if (!mod) return null
                        const badgeClass = mod.skipped
                          ? 'badge-yellow'
                          : mod.error
                            ? 'badge-red'
                            : 'badge-green'
                        const statusText = mod.skipped
                          ? 'skipped'
                          : mod.error
                            ? 'failed'
                            : 'completed'
                        const detailText = mod.skipped
                          ? mod.reason || 'Skipped'
                          : mod.error
                            ? mod.error
                            : row.summary(mod)

                        return (
                          <tr key={row.key}>
                            <td className="table-cell-mono">{row.label}</td>
                            <td>
                              <span className={`badge ${badgeClass}`}>{statusText}</span>
                            </td>
                            <td className="diag-detail-cell" style={{ wordBreak: 'break-word' }}>
                              {detailText}
                            </td>
                          </tr>
                        )
                      })
                    })()}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
          ) : mode === 'port_scan' ? (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunPortScan}>
            {portError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {portError}
                </span>
              </div>
            )}

            <div className="modal-form-group">
              <div className="diag-label-row">
                <label htmlFor="diag-ports">Explicit TCP Ports (1–65535)</label>
                <div className="diag-presets">
                  {PORT_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      className="diag-preset-chip"
                      onClick={() => {
                        setPortInput(preset.ports)
                        setPortError('')
                      }}
                      disabled={isScanningPorts}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
              <input
                id="diag-ports"
                className="diag-mono-input"
                type="text"
                value={portInput}
                onChange={(e) => {
                  setPortInput(e.target.value)
                  setPortError('')
                }}
                placeholder="e.g. 22, 80, 443, 8080"
                disabled={isScanningPorts}
                required
              />
            </div>

            <div className="diag-form-row">
              <div className="modal-form-group">
                <label htmlFor="diag-port-timeout">Timeout (0.1–5.0s)</label>
                <input
                  id="diag-port-timeout"
                  className="diag-mono-input"
                  type="number"
                  step="0.1"
                  min="0.1"
                  max="5.0"
                  value={portTimeout}
                  onChange={(e) => {
                    setPortTimeout(e.target.value)
                    setPortError('')
                  }}
                  disabled={isScanningPorts}
                  required
                />
              </div>
              <div className="modal-form-group">
                <label htmlFor="diag-max-workers">Max Workers (1–20)</label>
                <input
                  id="diag-max-workers"
                  className="diag-mono-input"
                  type="number"
                  step="1"
                  min="1"
                  max="20"
                  value={maxWorkers}
                  onChange={(e) => {
                    setMaxWorkers(e.target.value)
                    setPortError('')
                  }}
                  disabled={isScanningPorts}
                  required
                />
              </div>
            </div>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isScanningPorts}
              >
                {isScanningPorts ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Scanning ports...
                  </>
                ) : (
                  <>
                    <Play size={14} />
                    Run Port Scan
                  </>
                )}
              </button>
            </div>
          </form>

          {portResult && (
            <div className="diag-results-section" aria-live="polite">
              {portResult.error && (
                <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                    <AlertCircle size={15} />
                    {portResult.error}
                  </span>
                </div>
              )}

              <div className="diag-kpi-strip">
                <div className="diag-kpi-item">
                  <span>Resolved IP</span>
                  <strong className="table-cell-mono">{portResult.resolved_ip || 'Unresolved'}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Open</span>
                  <strong className="diag-text-green">{portResult.summary?.open ?? 0}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Closed</span>
                  <strong className="diag-text-red">{portResult.summary?.closed ?? 0}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Unknown</span>
                  <strong className="diag-text-yellow">{portResult.summary?.unknown ?? 0}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Duration</span>
                  <strong className="table-cell-mono">{portResult.total_duration_ms} ms</strong>
                </div>
              </div>

              <ScanReportActions asset={asset} results={portResult} scanType="port_scan" />

              <div className="dashboard-table-container diag-results-table-wrap">
                <table className="dashboard-table diag-results-table">
                  <thead>
                    <tr>
                      <th>Port</th>
                      <th>State</th>
                      <th>Response Time</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(portResult.ports || []).map((entry, idx) => (
                      <tr
                        key={entry.port}
                        className="diag-row-enter"
                        style={{ animationDelay: `${Math.min(idx * 28, 280)}ms` }}
                      >
                        <td className="table-cell-mono">{entry.port}</td>
                        <td>
                          <span className={`badge ${getPortBadgeClass(entry.state)}`}>
                            {entry.state === 'open' && <span className="diag-beacon-dot diag-beacon-online" />}
                            {entry.state}
                          </span>
                        </td>
                        <td className="table-cell-mono">{entry.response_time_ms} ms</td>
                        <td className="diag-detail-cell">{entry.error || 'TCP handshake succeeded'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : mode === 'host_check' ? (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunHostCheck}>
            {hostError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {hostError}
                </span>
              </div>
            )}

            <div className="modal-form-group">
              <div className="diag-label-row">
                <label htmlFor="diag-probe-ports">TCP Probe Ports</label>
                <div className="diag-presets">
                  {HOST_PROBE_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      className="diag-preset-chip"
                      onClick={() => {
                        setProbePortsInput(preset.ports)
                        setHostError('')
                      }}
                      disabled={isCheckingHost}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
              <input
                id="diag-probe-ports"
                className="diag-mono-input"
                type="text"
                value={probePortsInput}
                onChange={(e) => {
                  setProbePortsInput(e.target.value)
                  setHostError('')
                }}
                placeholder="e.g. 80, 443, 22, 8080"
                disabled={isCheckingHost}
                required
              />
            </div>

            <div className="modal-form-group">
              <label htmlFor="diag-host-timeout">Per-Port Timeout (0.1–5.0s)</label>
              <input
                id="diag-host-timeout"
                className="diag-mono-input"
                type="number"
                step="0.1"
                min="0.1"
                max="5.0"
                value={hostTimeout}
                onChange={(e) => {
                  setHostTimeout(e.target.value)
                  setHostError('')
                }}
                disabled={isCheckingHost}
                required
              />
            </div>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isCheckingHost}
              >
                {isCheckingHost ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Checking host...
                  </>
                ) : (
                  <>
                    <Activity size={14} />
                    Check Host Availability
                  </>
                )}
              </button>
            </div>
          </form>

          {hostResult && (
            <div className="diag-results-section diag-row-enter" aria-live="polite">
              <ScanReportActions asset={asset} results={hostResult} scanType="host_check" />
              <div className={`diag-host-card ${hostResult.online ? 'is-online' : 'is-offline'}`}>
                <div className="diag-host-status-row">
                  <div className="diag-host-status-left">
                    <span className={`diag-host-icon ${hostResult.online ? 'is-online' : 'is-offline'}`}>
                      {hostResult.online ? <Wifi size={18} /> : <WifiOff size={18} />}
                    </span>
                    <div>
                      <div className="diag-host-badge-line">
                        <span className={`diag-beacon-dot ${hostResult.online ? 'diag-beacon-online' : 'diag-beacon-offline'}`} />
                        <strong>{hostResult.online ? 'Host Online' : 'Host Unreachable / Offline'}</strong>
                      </div>
                      <span className="table-cell-mono" style={{ fontSize: '0.8rem' }}>
                        {hostResult.target}
                      </span>
                    </div>
                  </div>
                  <span className={`badge ${hostResult.online ? 'badge-green' : 'badge-red'}`}>
                    {hostResult.online ? <CheckCircle2 size={12} style={{ marginRight: '4px' }} /> : <AlertCircle size={12} style={{ marginRight: '4px' }} />}
                    {hostResult.status}
                  </span>
                </div>

                <div className="diag-host-metrics">
                  <div>
                    <span>Response Time</span>
                    <strong className="table-cell-mono">
                      <Clock size={12} style={{ marginRight: '4px', verticalAlign: '-1px' }} />
                      {hostResult.response_time_ms} ms
                    </strong>
                  </div>
                  <div>
                    <span>Probe Ports</span>
                    <strong className="table-cell-mono">
                      {(hostResult.probe_ports || []).join(', ')}
                    </strong>
                  </div>
                  <div>
                    <span>Timeout</span>
                    <strong className="table-cell-mono">{hostResult.timeout}s</strong>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      ) : mode === 'dns_lookup' ? (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunDnsLookup}>
            {dnsError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {dnsError}
                </span>
              </div>
            )}

            <div className="modal-form-group">
              <label htmlFor="diag-dns-timeout">Query Timeout (0.1–5.0s)</label>
              <input
                id="diag-dns-timeout"
                className="diag-mono-input"
                type="number"
                step="0.1"
                min="0.1"
                max="5.0"
                value={dnsTimeout}
                onChange={(e) => {
                  setDnsTimeout(e.target.value)
                  setDnsError('')
                }}
                disabled={isLookingUpDns}
                required
              />
            </div>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isLookingUpDns}
              >
                {isLookingUpDns ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Looking up DNS...
                  </>
                ) : (
                  <>
                    <Globe size={14} />
                    Run DNS Lookup
                  </>
                )}
              </button>
            </div>
          </form>

          {dnsResult && (
            <div className="diag-results-section diag-row-enter" aria-live="polite">
              <ScanReportActions asset={asset} results={dnsResult} scanType="dns_lookup" />
              {dnsResult.error && (
                <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                    <AlertCircle size={15} />
                    {dnsResult.error}
                  </span>
                </div>
              )}

              <div className="diag-kpi-strip">
                <div className="diag-kpi-item">
                  <span>Domain</span>
                  <strong className="table-cell-mono">{dnsResult.domain || '—'}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Record types</span>
                  <strong className="table-cell-mono">
                    {Object.keys(dnsResult.records || {}).length}
                  </strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Duration</span>
                  <strong className="table-cell-mono">{dnsResult.duration_ms ?? '—'} ms</strong>
                </div>
              </div>

              <div className="dashboard-table-container diag-results-table-wrap">
                <table className="dashboard-table diag-results-table">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Value</th>
                      <th>TTL</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(() => {
                      const recordTypes = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'TXT']
                      const records = dnsResult.records || {}
                      const errors = dnsResult.errors || {}
                      const rows = []

                      recordTypes.forEach((type) => {
                        const entries = Array.isArray(records[type]) ? records[type] : []
                        if (entries.length === 0) {
                          rows.push({
                            key: `${type}-empty`,
                            type,
                            value: errors[type] ? '—' : '(no records)',
                            ttl: '—',
                            details: errors[type] || 'No records returned',
                            isError: Boolean(errors[type]),
                          })
                          return
                        }
                        entries.forEach((entry, index) => {
                          rows.push({
                            key: `${type}-${index}-${entry.value}`,
                            type,
                            value: entry.value ?? '—',
                            ttl: entry.ttl ?? '—',
                            details:
                              type === 'MX' && entry.priority !== undefined
                                ? `priority ${entry.priority}`
                                : 'Record resolved',
                            isError: false,
                          })
                        })
                      })

                      return rows.map((row, idx) => (
                        <tr
                          key={row.key}
                          className="diag-row-enter"
                          style={{ animationDelay: `${Math.min(idx * 24, 280)}ms` }}
                        >
                          <td className="table-cell-mono">{row.type}</td>
                          <td className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{row.value}</td>
                          <td className="table-cell-mono">{row.ttl}</td>
                          <td className={`diag-detail-cell ${row.isError ? 'diag-text-yellow' : ''}`}>
                            {row.details}
                          </td>
                        </tr>
                      ))
                    })()}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : mode === 'http_check' ? (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunHttpCheck}>
            {httpError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {httpError}
                </span>
              </div>
            )}

            <div className="modal-form-group">
              <label htmlFor="diag-http-url">URL (http/https or hostname)</label>
              <input
                id="diag-http-url"
                className="diag-mono-input"
                type="text"
                value={httpUrl}
                onChange={(e) => {
                  setHttpUrl(e.target.value)
                  setHttpError('')
                }}
                placeholder="e.g. https://example.com"
                disabled={isCheckingHttp}
                required
              />
            </div>

            <div className="modal-form-group">
              <label htmlFor="diag-http-timeout">Request Timeout (0.1–5.0s)</label>
              <input
                id="diag-http-timeout"
                className="diag-mono-input"
                type="number"
                step="0.1"
                min="0.1"
                max="5.0"
                value={httpTimeout}
                onChange={(e) => {
                  setHttpTimeout(e.target.value)
                  setHttpError('')
                }}
                disabled={isCheckingHttp}
                required
              />
            </div>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isCheckingHttp}
              >
                {isCheckingHttp ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Checking HTTP...
                  </>
                ) : (
                  <>
                    <Link size={14} />
                    Run HTTP Check
                  </>
                )}
              </button>
            </div>
          </form>

          {httpResult && (
            <div className="diag-results-section diag-row-enter" aria-live="polite">
              <ScanReportActions asset={asset} results={httpResult} scanType="http_check" />
              {httpResult.error && (
                <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                    <AlertCircle size={15} />
                    {httpResult.error}
                  </span>
                </div>
              )}

              <div className="diag-kpi-strip">
                <div className="diag-kpi-item">
                  <span>Status</span>
                  <strong className="table-cell-mono">{httpResult.status_code ?? '—'}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Response time</span>
                  <strong className="table-cell-mono">{httpResult.response_time_ms ?? '—'} ms</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Redirects</span>
                  <strong className="table-cell-mono">{(httpResult.redirects || []).length}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Content type</span>
                  <strong className="table-cell-mono" style={{ fontSize: '0.8rem' }}>{httpResult.content_type || '—'}</strong>
                </div>
              </div>

              <div className="diag-host-card is-online">
                <div className="diag-host-status-row">
                  <div className="diag-host-status-left">
                    <span className="diag-host-icon is-online">
                      <Link size={18} />
                    </span>
                    <div>
                      <div className="diag-host-badge-line">
                        <span className="diag-beacon-dot diag-beacon-online" />
                        <strong>{httpResult.status_code ? `HTTP ${httpResult.status_code}` : 'No HTTP response'}</strong>
                      </div>
                      <span className="table-cell-mono" style={{ fontSize: '0.8rem', wordBreak: 'break-word' }}>
                        {httpResult.final_url || httpResult.url}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="diag-host-metrics">
                  <div>
                    <span>Requested URL</span>
                    <strong className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{httpResult.url || '—'}</strong>
                  </div>
                  <div>
                    <span>Final URL</span>
                    <strong className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{httpResult.final_url || '—'}</strong>
                  </div>
                  <div>
                    <span>Error</span>
                    <strong className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{httpResult.error || 'None'}</strong>
                  </div>
                </div>
              </div>

              <div className="dashboard-table-container diag-results-table-wrap">
                <table className="dashboard-table diag-results-table">
                  <thead>
                    <tr>
                      <th>Header</th>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(httpResult.headers || {}).length === 0 ? (
                      <tr>
                        <td className="table-cell-mono">(none)</td>
                        <td className="diag-detail-cell">No headers captured</td>
                      </tr>
                    ) : (
                      Object.entries(httpResult.headers || {}).map(([key, value]) => (
                        <tr key={key}>
                          <td className="table-cell-mono">{key}</td>
                          <td className="diag-detail-cell" style={{ wordBreak: 'break-word' }}>{String(value)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : mode === 'tls_check' ? (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunTlsCheck}>
            {tlsError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {tlsError}
                </span>
              </div>
            )}

            <div className="diag-form-row">
              <div className="modal-form-group">
                <label htmlFor="diag-tls-port">Port (1–65535)</label>
                <input
                  id="diag-tls-port"
                  className="diag-mono-input"
                  type="number"
                  step="1"
                  min="1"
                  max="65535"
                  value={tlsPort}
                  onChange={(e) => {
                    setTlsPort(e.target.value)
                    setTlsError('')
                  }}
                  disabled={isCheckingTls}
                  required
                />
              </div>
              <div className="modal-form-group">
                <label htmlFor="diag-tls-timeout">Timeout (0.1–5.0s)</label>
                <input
                  id="diag-tls-timeout"
                  className="diag-mono-input"
                  type="number"
                  step="0.1"
                  min="0.1"
                  max="5.0"
                  value={tlsTimeout}
                  onChange={(e) => {
                    setTlsTimeout(e.target.value)
                    setTlsError('')
                  }}
                  disabled={isCheckingTls}
                  required
                />
              </div>
            </div>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isCheckingTls}
              >
                {isCheckingTls ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Checking TLS...
                  </>
                ) : (
                  <>
                    <Lock size={14} />
                    Run TLS Check
                  </>
                )}
              </button>
            </div>
          </form>

          {tlsResult && (
            <div className="diag-results-section diag-row-enter" aria-live="polite">
              <ScanReportActions asset={asset} results={tlsResult} scanType="tls_check" />
              {tlsResult.error && (
                <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                    <AlertCircle size={15} />
                    {tlsResult.error}
                  </span>
                </div>
              )}

              <div className="diag-kpi-strip">
                <div className="diag-kpi-item">
                  <span>Valid</span>
                  <strong className={tlsResult.valid ? 'diag-text-green' : 'diag-text-red'}>
                    {tlsResult.valid ? 'Yes' : 'No'}
                  </strong>
                </div>
                <div className="diag-kpi-item">
                  <span>TLS version</span>
                  <strong className="table-cell-mono">{tlsResult.tls_version || '—'}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Days left</span>
                  <strong className="table-cell-mono">{tlsResult.days_until_expiry ?? '—'}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Response time</span>
                  <strong className="table-cell-mono">{tlsResult.response_time_ms ?? '—'} ms</strong>
                </div>
              </div>

              <div className={`diag-host-card ${tlsResult.valid ? 'is-online' : 'is-offline'}`}>
                <div className="diag-host-status-row">
                  <div className="diag-host-status-left">
                    <span className={`diag-host-icon ${tlsResult.valid ? 'is-online' : 'is-offline'}`}>
                      {tlsResult.valid ? <CheckCircle2 size={18} /> : <AlertCircle size={18} />}
                    </span>
                    <div>
                      <div className="diag-host-badge-line">
                        <span className={`diag-beacon-dot ${tlsResult.valid ? 'diag-beacon-online' : 'diag-beacon-offline'}`} />
                        <strong>{tlsResult.valid ? 'Certificate valid' : 'Certificate invalid / check failed'}</strong>
                      </div>
                      <span className="table-cell-mono" style={{ fontSize: '0.8rem' }}>
                        {tlsResult.hostname}:{tlsResult.port}
                      </span>
                    </div>
                  </div>
                  <span className={`badge ${tlsResult.valid ? 'badge-green' : 'badge-red'}`}>{tlsResult.tls_version || 'TLS'}</span>
                </div>

                <div className="diag-host-metrics">
                  <div>
                    <span>Subject CN</span>
                    <strong className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{tlsResult.subject?.commonName || '—'}</strong>
                  </div>
                  <div>
                    <span>Issuer CN</span>
                    <strong className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{tlsResult.issuer?.commonName || '—'}</strong>
                  </div>
                  <div>
                    <span>Expires at</span>
                    <strong className="table-cell-mono" style={{ wordBreak: 'break-word' }}>{tlsResult.expires_at || '—'}</strong>
                  </div>
                </div>
              </div>

              <div className="dashboard-table-container diag-results-table-wrap">
                <table className="dashboard-table diag-results-table">
                  <thead>
                    <tr>
                      <th>Field</th>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      ['Hostname', tlsResult.hostname || '—'],
                      ['Port', tlsResult.port ?? '—'],
                      ['Subject', tlsResult.subject ? Object.entries(tlsResult.subject).map(([k,v]) => `${k}=${v}`).join(', ') : '—'],
                      ['Issuer', tlsResult.issuer ? Object.entries(tlsResult.issuer).map(([k,v]) => `${k}=${v}`).join(', ') : '—'],
                      ['SANs', Array.isArray(tlsResult.san) && tlsResult.san.length ? tlsResult.san.join(', ') : '—'],
                      ['Error', tlsResult.error || 'None'],
                    ].map(([label, value]) => (
                      <tr key={label}>
                        <td className="table-cell-mono">{label}</td>
                        <td className="diag-detail-cell" style={{ wordBreak: 'break-word' }}>{String(value)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div role="tabpanel" className="diag-panel-body">
          <form className="modal-form" onSubmit={handleRunHostDiscovery}>
            {discoveryError && (
              <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                  <AlertCircle size={15} />
                  {discoveryError}
                </span>
              </div>
            )}

            <div className="diag-form-row">
              <div className="modal-form-group">
                <label htmlFor="diag-discovery-network">Local IPv4 Subnet (Optional CIDR)</label>
                <input
                  id="diag-discovery-network"
                  className="diag-mono-input"
                  type="text"
                  value={discoveryNetwork}
                  onChange={(e) => {
                    setDiscoveryNetwork(e.target.value)
                    setDiscoveryError('')
                  }}
                  placeholder="Leave empty to discover hosts for this page"
                  disabled={isDiscoveringHosts}
                />
              </div>
              <div className="modal-form-group">
                <label htmlFor="diag-discovery-timeout">Timeout (0.1–5.0s)</label>
                <input
                  id="diag-discovery-timeout"
                  className="diag-mono-input"
                  type="number"
                  step="0.1"
                  min="0.1"
                  max="5.0"
                  value={discoveryTimeout}
                  onChange={(e) => {
                    setDiscoveryTimeout(e.target.value)
                    setDiscoveryError('')
                  }}
                  disabled={isDiscoveringHosts}
                  required
                />
              </div>
            </div>

            <div className="diag-submit-row diag-submit-end">
              <button
                className="action-btn action-btn-primary diag-run-btn"
                type="submit"
                disabled={isDiscoveringHosts}
              >
                {isDiscoveringHosts ? (
                  <>
                    <Loader2 size={14} className="is-spinning" />
                    Discovering hosts...
                  </>
                ) : (
                  <>
                    <Network size={14} />
                    Run Host Discovery
                  </>
                )}
              </button>
            </div>
          </form>

          {discoveryResult && (
            <div className="diag-results-section diag-row-enter" aria-live="polite">
              <ScanReportActions asset={asset} results={discoveryResult} scanType="host_discovery" />
              {discoveryResult.error && (
                <div className="dashboard-alert dashboard-alert-error diag-inline-alert" role="alert">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                    <AlertCircle size={15} />
                    {discoveryResult.error}
                  </span>
                </div>
              )}

              <div className="diag-kpi-strip">
                <div className="diag-kpi-item">
                  <span>Network</span>
                  <strong className="table-cell-mono">{discoveryResult.network || '—'}</strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Discovered</span>
                  <strong className="diag-text-green">
                    {discoveryResult.summary?.discovered ?? 0}
                  </strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Scanned hosts</span>
                  <strong className="table-cell-mono">
                    {discoveryResult.summary?.scanned_hosts ?? 0}
                  </strong>
                </div>
                <div className="diag-kpi-item">
                  <span>Duration</span>
                  <strong className="table-cell-mono">
                    {discoveryResult.total_duration_ms ?? '—'} ms
                  </strong>
                </div>
              </div>

              <div className="dashboard-table-container diag-results-table-wrap">
                <table className="dashboard-table diag-results-table">
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>MAC Address</th>
                      <th>Hostname</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Array.isArray(discoveryResult.hosts) && discoveryResult.hosts.length > 0 ? (
                      discoveryResult.hosts.map((host, idx) => (
                        <tr
                          key={host.ip}
                          className="diag-row-enter"
                          style={{ animationDelay: `${Math.min(idx * 24, 280)}ms` }}
                        >
                          <td className="table-cell-mono">{host.ip}</td>
                          <td className="table-cell-mono">{host.mac || '—'}</td>
                          <td className="diag-detail-cell">{host.hostname || '—'}</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td className="table-cell-mono">(none)</td>
                        <td className="table-cell-mono">—</td>
                        <td className="diag-detail-cell">No hosts discovered</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
        </section>
      </div>
    </ModalDialog>
  )
}
