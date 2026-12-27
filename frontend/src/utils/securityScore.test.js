import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getSecurityAssessment } from './securityScore.js'

test('scores all observed TLS and HTTPS baseline checks as passed', () => {
  const assessment = getSecurityAssessment('full_scan', {
    modules: {
      tls_check: {
        valid: true,
        days_until_expiry: 90,
        error: null,
      },
      http_check: {
        status_code: 200,
        url: 'https://example.test/',
        final_url: 'https://example.test/',
        error: null,
        headers: {
          'Strict-Transport-Security': 'max-age=31536000',
          'Content-Security-Policy': "default-src 'self'",
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        },
      },
    },
  })

  assert.equal(assessment.score, 100)
  assert.equal(assessment.passedCount, 7)
  assert.equal(assessment.totalCount, 7)
})

test('scores an unencrypted HTTP response and missing baseline headers as review items', () => {
  const assessment = getSecurityAssessment('http_check', {
    status_code: 200,
    url: 'http://example.test/',
    final_url: 'http://example.test/',
    headers: {},
  })

  assert.equal(assessment.score, 0)
  assert.equal(assessment.totalCount, 4)
  assert.equal(assessment.checks.some((check) => check.label === 'HTTP Strict Transport Security'), false)
})

test('does not score scans without a verified TLS or HTTP response', () => {
  const assessment = getSecurityAssessment('full_scan', {
    modules: {
      tls_check: {
        valid: false,
        error: 'TLS connection timed out.',
      },
      http_check: {
        status_code: null,
        error: 'Connection failed.',
      },
      port_scan: {
        ports: [{ port: 22, state: 'open' }],
      },
    },
  })

  assert.equal(assessment.score, null)
  assert.equal(assessment.totalCount, 0)
})

test('flags certificates within the 14-day expiry window', () => {
  const assessment = getSecurityAssessment('tls_check', {
    valid: true,
    days_until_expiry: 14,
    error: null,
  })

  assert.equal(assessment.score, 50)
  assert.equal(assessment.checks[1].passed, false)
})

test('flags a certificate verification failure as a failed control', () => {
  const assessment = getSecurityAssessment('tls_check', {
    valid: false,
    error: 'TLS certificate verification failed: certificate expired.',
  })

  assert.equal(assessment.score, 0)
  assert.equal(assessment.checks[0].passed, false)
})
