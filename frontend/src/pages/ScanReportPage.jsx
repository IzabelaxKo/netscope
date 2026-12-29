import { useMemo, useState } from 'react'
import {
  AlertCircle,
  ArrowLeft,
  Check,
  Copy,
  Download,
  Printer,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import ScanResultVisualization from '../components/ScanResultVisualization.jsx'
import {
  formatScanResults,
  getScanResults,
  getScanType,
  getScanTypeLabel,
} from '../utils/scanReport.js'
import { getSecurityAssessment } from '../utils/securityScore.js'
import { redactScanForSharing } from '../utils/safeScanReport.js'

function formatTimestamp(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString()
}

function ReportSummaryItem({ label, value, mono = false }) {
  return (
    <div className="scan-report-summary-item">
      <span>{label}</span>
      <strong className={mono ? 'table-cell-mono' : ''}>{value || '—'}</strong>
    </div>
  )
}

export default function ScanReportPage({ scan, assetName, returnLabel, onBack }) {
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const [sharingSafe, setSharingSafe] = useState(false)
  const displayScan = useMemo(
    () => sharingSafe ? redactScanForSharing(scan) : scan,
    [scan, sharingSafe],
  )
  const report = useMemo(() => formatScanResults(displayScan), [displayScan])
  const results = useMemo(() => getScanResults(displayScan), [displayScan])
  const originalResults = useMemo(() => getScanResults(scan), [scan])
  const jsonReport = useMemo(
    () => (results ? JSON.stringify(results, null, 2) : ''),
    [results],
  )
  const scanType = getScanType(scan)
  const target = results?.raw_target || results?.target || results?.network
  const displayAssetName = sharingSafe
    ? 'Redacted asset'
    : assetName || `Asset #${scan.asset_id}`
  const assessment = useMemo(
    () => getSecurityAssessment(scanType, originalResults),
    [scanType, originalResults],
  )
  const modules = scanType === 'full_scan' ? results?.modules : null
  const portResult = scanType === 'port_scan' ? results : modules?.port_scan
  const openPorts = Array.isArray(portResult?.ports)
    ? portResult.ports.filter((port) => port.state === 'open')
    : []
  const status = (scan.status || 'unknown').toLowerCase()
  const statusClass =
    status === 'completed' ? 'badge-green' : status === 'failed' ? 'badge-red' : 'badge-yellow'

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
        let copiedToClipboard
        try {
          textarea.select()
          copiedToClipboard = document.execCommand('copy')
        } finally {
          document.body.removeChild(textarea)
        }
        if (!copiedToClipboard) throw new Error('Clipboard access is unavailable.')
      }
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch (copyError) {
      setError(copyError instanceof Error ? copyError.message : 'Could not copy scan report.')
    }
  }

  const handleDownload = () => {
    setError('')
    try {
      const blob = new Blob([report], { type: 'text/plain;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `netscope-scan-${scan.id}.txt`
      try {
        document.body.appendChild(link)
        link.click()
      } finally {
        if (link.parentNode) document.body.removeChild(link)
        window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      }
    } catch (downloadError) {
      setError(
        downloadError instanceof Error ? downloadError.message : 'Could not download scan report.',
      )
    }
  }

  const handleDownloadJson = () => {
    setError('')
    try {
      const blob = new Blob([jsonReport], { type: 'application/json;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `netscope-scan-${scan.id}.json`
      try {
        document.body.appendChild(link)
        link.click()
      } finally {
        if (link.parentNode) document.body.removeChild(link)
        window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      }
    } catch (downloadError) {
      setError(
        downloadError instanceof Error ? downloadError.message : 'Could not download scan JSON.',
      )
    }
  }

  return (
    <section className="scan-report-page" aria-labelledby="scan-report-title">
      <div className="scan-report-toolbar">
        <button className="action-btn action-btn-outline" type="button" onClick={onBack}>
          <ArrowLeft size={14} />
          Back to {returnLabel}
        </button>
        <div className="scan-report-actions">
          <button className="action-btn action-btn-outline" type="button" onClick={handleCopy}>
            {copied ? <Check size={13} /> : <Copy size={13} />}
            {copied ? 'Copied!' : 'Copy report'}
          </button>
          <button className="action-btn action-btn-outline" type="button" onClick={handleDownload}>
            <Download size={13} />
            Download TXT
          </button>
          <button
            className="action-btn action-btn-outline"
            type="button"
            onClick={handleDownloadJson}
            disabled={!results}
          >
            <Download size={13} />
            Download JSON
          </button>
          <button
            className="action-btn action-btn-outline"
            type="button"
            onClick={() => window.print()}
          >
            <Printer size={13} />
            Print / Save PDF
          </button>
        </div>
      </div>

      <label className="scan-report-share-toggle">
        <input
          type="checkbox"
          checked={sharingSafe}
          onChange={(event) => setSharingSafe(event.target.checked)}
        />
        <span>
          <strong>Sharing-safe view</strong>
          <small>Hide asset identifiers, network addresses, DNS records, and diagnostic error details in this view and exports.</small>
        </span>
      </label>

      <div className="scan-report-heading">
        <div>
          <p className="dashboard-eyebrow">Scan results</p>
          <h2 id="scan-report-title">Scan Run #{scan.id}</h2>
        </div>
        <span className={`badge ${statusClass}`}>{status}</span>
      </div>

      <div className="scan-report-summary">
        <ReportSummaryItem label="Asset" value={displayAssetName} />
        <ReportSummaryItem label="Scan type" value={getScanTypeLabel(scan)} />
        <ReportSummaryItem label="Target" value={target} mono />
        <ReportSummaryItem label="Started" value={formatTimestamp(scan.created_at)} />
        <ReportSummaryItem label="Completed" value={formatTimestamp(scan.completed_at)} />
      </div>

      <section className="dashboard-panel scan-report-panel" aria-labelledby="scan-report-output-title">
        <section className="scan-report-executive" aria-labelledby="scan-executive-title">
          <div className="scan-report-executive-score">
            <span className="portfolio-label">Baseline checks</span>
            <strong>{assessment.score == null ? '—' : `${assessment.score}%`}</strong>
            <span>
              {assessment.totalCount
                ? `${assessment.passedCount} of ${assessment.totalCount} observed checks passed`
                : 'No scored HTTP/TLS checks in this run'}
            </span>
          </div>
          <div className="scan-report-executive-copy">
            <p className="dashboard-eyebrow">Executive summary</p>
            <h3 id="scan-executive-title">
              {assessment.score == null
                ? 'More evidence needed'
                : assessment.checks.some((check) => !check.passed)
                  ? 'Review items observed'
                  : 'Observed baseline checks passed'}
            </h3>
            <p>
              This score reflects only the HTTP/TLS checks available in this scan.
              It is a baseline indicator, not a vulnerability assessment or proof
              that the asset is secure.
            </p>
          </div>
        </section>

        {(assessment.checks.length > 0 || openPorts.length > 0) && (
          <section className="scan-report-findings" aria-labelledby="scan-report-findings-title">
            <div className="scan-report-findings-heading">
              <div>
                <h3 id="scan-report-findings-title">Observed checks and exposure</h3>
                <p>Review these observations in context; open ports are not, by themselves, vulnerabilities.</p>
              </div>
              {openPorts.length > 0 && (
                <span className="badge badge-yellow">
                  {openPorts.length} open TCP port{openPorts.length === 1 ? '' : 's'} observed
                </span>
              )}
            </div>
            {assessment.checks.length > 0 && (
              <ul className="scan-report-check-list">
                {assessment.checks.map((check) => (
                  <li key={check.label} className={check.passed ? 'is-passed' : 'needs-review'}>
                    <span className="scan-report-check-icon" aria-hidden="true">
                      {check.passed ? <ShieldCheck size={15} /> : <ShieldAlert size={15} />}
                    </span>
                    <span>
                      <strong>{check.label}</strong>
                      <small>
                        {sharingSafe
                          ? 'Observed outcome retained; technical detail hidden in sharing-safe view.'
                          : check.detail}
                      </small>
                    </span>
                    <span className={`badge ${check.passed ? 'badge-green' : 'badge-yellow'}`}>
                      {check.passed ? 'Observed' : 'Review'}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {openPorts.length > 0 && (
              <div className="scan-report-port-observations">
                <strong>Open TCP ports</strong>
                <div>
                  {openPorts.map((port) => (
                    <code key={port.port}>{port.port}</code>
                  ))}
                </div>
              </div>
            )}
          </section>
        )}

        <div className="scan-report-panel-heading">
          <h3 id="scan-report-output-title">Scan analysis</h3>
          <p>Visual summaries and findings rendered from the stored JSON result.</p>
        </div>
        {error && (
          <p className="scan-report-error" role="alert">
            <AlertCircle size={14} />
            {error}
          </p>
        )}
        <ScanResultVisualization scanType={scanType} results={results} />
        <details className="scan-json-details">
          <summary>View raw JSON results</summary>
          <pre className="scan-report-viewer">
            {jsonReport || 'No JSON results recorded.'}
          </pre>
        </details>
      </section>
    </section>
  )
}
