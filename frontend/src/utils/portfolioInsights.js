import { getScanResults, getScanType } from './scanReport.js'
import { getSecurityAssessment } from './securityScore.js'

function scanOrder(first, second) {
  const firstId = Number(first.id) || 0
  const secondId = Number(second.id) || 0
  return secondId - firstId
}

function assessmentForScan(scan) {
  const results = getScanResults(scan)
  if (!results || scan.status !== 'completed') return null
  return getSecurityAssessment(getScanType(scan), results)
}

export function getPortfolioInsights(assets = [], scanRuns = []) {
  const latestByAsset = new Map()
  const sortedScans = [...scanRuns].sort(scanOrder)
  sortedScans.forEach((scan) => {
    if (!latestByAsset.has(scan.asset_id)) latestByAsset.set(scan.asset_id, scan)
  })

  const assetRows = assets.map((asset) => {
    const latestScan = latestByAsset.get(asset.id) || null
    const assessment = latestScan ? assessmentForScan(latestScan) : null
    const failedControls = assessment?.checks.filter((check) => !check.passed) || []
    return {
      asset,
      latestScan,
      assessment,
      score: assessment?.score ?? null,
      failedControls,
      needsReview:
        !latestScan ||
        latestScan.status !== 'completed' ||
        assessment?.score == null ||
        failedControls.length > 0,
    }
  })

  const assessedAssets = assetRows.filter((row) => row.score !== null)
  const averageScore = assessedAssets.length
    ? Math.round(assessedAssets.reduce((total, row) => total + row.score, 0) / assessedAssets.length)
    : null
  const completedLatest = assetRows.filter(
    (row) => row.latestScan?.status === 'completed',
  ).length
  const coverage = assets.length ? Math.round((completedLatest / assets.length) * 100) : 0

  const trend = [...scanRuns]
    .filter((scan) => scan.status === 'completed')
    .map((scan) => ({
      id: scan.id,
      assetId: scan.asset_id,
      createdAt: scan.created_at,
      assessment: assessmentForScan(scan),
    }))
    .filter((point) => point.assessment?.score !== null && point.assessment?.score !== undefined)
    .sort((first, second) => {
      const byTime = new Date(first.createdAt || 0) - new Date(second.createdAt || 0)
      return byTime || (Number(first.id) || 0) - (Number(second.id) || 0)
    })
    .slice(-8)
    .map((point) => ({ id: point.id, assetId: point.assetId, score: point.assessment.score }))

  const attention = [...assetRows]
    .filter((row) => row.needsReview)
    .sort((first, second) => {
      if (first.score === null) return second.score === null ? 0 : -1
      if (second.score === null) return 1
      return first.score - second.score
    })
    .slice(0, 5)

  return {
    averageScore,
    assessedAssetCount: assessedAssets.length,
    scannedAssetCount: completedLatest,
    coverage,
    reviewCount: assetRows.filter((row) => row.needsReview).length,
    trend,
    attention,
  }
}
