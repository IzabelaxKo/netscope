import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getPortfolioInsights } from './portfolioInsights.js'

const passingFullScan = {
  scan_type: 'full_scan',
  modules: {
    tls_check: { valid: true, days_until_expiry: 90 },
    http_check: {
      status_code: 200,
      url: 'https://asset.test/',
      final_url: 'https://asset.test/',
      headers: {
        'Strict-Transport-Security': 'max-age=31536000',
        'Content-Security-Policy': "default-src 'self'",
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
      },
    },
  },
}

test('summarizes latest per-asset posture, coverage, and review queue', () => {
  const insights = getPortfolioInsights(
    [{ id: 1, name: 'Good' }, { id: 2, name: 'Unscanned' }],
    [{ id: 1, asset_id: 1, status: 'completed', results_json: passingFullScan }],
  )

  assert.equal(insights.averageScore, 100)
  assert.equal(insights.assessedAssetCount, 1)
  assert.equal(insights.coverage, 50)
  assert.equal(insights.reviewCount, 1)
  assert.equal(insights.attention[0].asset.name, 'Unscanned')
})

test('does not score failed scans and ignores results without scored controls', () => {
  const insights = getPortfolioInsights(
    [{ id: 1, name: 'Unavailable' }],
    [{
      id: 2,
      asset_id: 1,
      status: 'failed',
      results_json: passingFullScan,
    }],
  )

  assert.equal(insights.averageScore, null)
  assert.equal(insights.coverage, 0)
  assert.equal(insights.trend.length, 0)
})
