import { useMemo, useState } from 'react'
import { AlertCircle, ArrowLeft, Check, Copy, Download } from 'lucide-react'
import ScanResultVisualization from '../components/ScanResultVisualization.jsx'
import {
  formatScanResults,
  getScanResults,
  getScanType,
  getScanTypeLabel,
} from '../utils/scanReport.js'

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
  const report = useMemo(() => formatScanResults(scan), [scan])
  const results = useMemo(() => getScanResults(scan), [scan])
  const jsonReport = useMemo(
    () => (results ? JSON.stringify(results, null, 2) : ''),
    [results],
  )
  const scanType = getScanType(scan)
  const target = results?.raw_target || results?.target || results?.network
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
        </div>
      </div>

      <div className="scan-report-heading">
        <div>
          <p className="dashboard-eyebrow">Scan results</p>
          <h2 id="scan-report-title">Scan Run #{scan.id}</h2>
        </div>
        <span className={`badge ${statusClass}`}>{status}</span>
      </div>

      <div className="scan-report-summary">
        <ReportSummaryItem label="Asset" value={assetName || `Asset #${scan.asset_id}`} />
        <ReportSummaryItem label="Scan type" value={getScanTypeLabel(scan)} />
        <ReportSummaryItem label="Target" value={target} mono />
        <ReportSummaryItem label="Started" value={formatTimestamp(scan.created_at)} />
        <ReportSummaryItem label="Completed" value={formatTimestamp(scan.completed_at)} />
      </div>

      <section className="dashboard-panel scan-report-panel" aria-labelledby="scan-report-output-title">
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
